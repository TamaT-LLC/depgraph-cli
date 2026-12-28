//! Reading the rows of one scan on several connections at once.
//!
//! SQLite hands out the rows of one connection one after the other, so more
//! threads read a table faster only over connections of their own.

use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, ScopedJoinHandle},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use depgraph_protocol::parallel::{available_threads, joined};
use rusqlite::{Connection, OpenFlags, Row};

use crate::{
    read_cache::open_same_file,
    row_scan::{rowid_range, visit_rows_between},
};

/// Fewer rows than this are read before another connection is ready. The tests
/// split small tables too.
const MIN_ROWS_PER_CONNECTION: usize = if cfg!(test) { 4 } else { 16 * 1024 };
/// How many steps of SQLite's virtual machine a reader takes before it looks
/// whether it still has to go on.
const STEPS_BETWEEN_STOP_CHECKS: i32 = 10_000;
/// One connection reads sooner than it would after a wait for the others.
const TIME_TO_WAIT_FOR_HELP: Duration = Duration::ZERO;
const TIME_BETWEEN_CANCELLATION_CHECKS: Duration = Duration::from_millis(1);

thread_local! {
    /// The read transaction of this thread whose state other connections can
    /// find again.
    static SHARED_READ: RefCell<Option<(usize, CommitWatch)>> = const { RefCell::new(None) };
}

/// Another connection to the same database, which tells whether anybody else
/// has committed since it was opened.
pub(crate) struct CommitWatch {
    connection: Connection,
    data_version: i64,
}

impl CommitWatch {
    /// To be called before the read transaction of `connection` begins. `None`
    /// when there can be no second connection.
    pub(crate) fn start(connection: &Connection) -> Option<Self> {
        open_same_file(connection, |path| {
            let connection = open_read_only(path)?;
            connection.busy_timeout(TIME_TO_WAIT_FOR_HELP)?;
            let data_version = data_version(&connection)?;
            Ok(Self {
                connection,
                data_version,
            })
        })
    }

    fn has_seen_no_commit(&self) -> bool {
        data_version(&self.connection).is_ok_and(|now| now == self.data_version)
    }
}

/// While this lives, other connections may help the read transaction that it
/// was made for.
#[must_use = "dropping this leaves the transaction to its own connection"]
pub(crate) struct SharedRead {
    previous: Option<(usize, CommitWatch)>,
}

impl SharedRead {
    /// To be called right after the read transaction of `connection` began. The
    /// transaction must not write.
    pub(crate) fn start(connection: &Connection, watch: Option<CommitWatch>) -> Self {
        // The first read fixes the state that the transaction sees. Without a
        // commit until then, it is the state that `watch` started with.
        let is_fixed = connection
            .query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .is_ok();
        let shared = watch
            .filter(|watch| is_fixed && watch.has_seen_no_commit())
            .map(|watch| (connection_key(connection), watch));
        Self {
            previous: SHARED_READ.replace(shared),
        }
    }
}

impl Drop for SharedRead {
    fn drop(&mut self) {
        SHARED_READ.set(self.previous.take());
    }
}

fn connection_key(connection: &Connection) -> usize {
    std::ptr::from_ref(connection) as usize
}

fn data_version(connection: &Connection) -> Result<i64> {
    Ok(connection.query_row("PRAGMA data_version", [], |row| row.get(0))?)
}

fn open_read_only(path: &str) -> Result<Connection> {
    // One pass over a table gains nothing from the larger cache of a store.
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// Splits the rows of `scan_id` into parts in storage order, and folds each
/// part with `visit` from what `start` returns, several at once when there are
/// enough rows.
pub(crate) fn fold_rows<P: Send>(
    connection: &Connection,
    table: &str,
    columns: &str,
    scan_id: &str,
    start: impl Fn() -> P + Sync,
    visit: impl Fn(&mut P, &Row<'_>) -> Result<()> + Sync,
) -> Result<Vec<P>> {
    let Some(rowids) = rowid_range(connection, table, scan_id)? else {
        return Ok(Vec::new());
    };
    let rows = usize::try_from(rowids.1.abs_diff(rowids.0)).unwrap_or(usize::MAX);
    let readers = open_readers(connection, rows);
    read_parts(connection, readers, rowids, |connection, rowids| {
        let mut part = start();
        let mut visit = |row: &Row<'_>| visit(&mut part, row);
        visit_rows_between(connection, table, columns, scan_id, rowids, &mut visit)?;
        Ok(part)
    })
}

/// Other connections that see the same rows.
#[derive(Default)]
pub(crate) struct Readers {
    connections: Vec<Connection>,
    must_stop: Arc<AtomicBool>,
}

impl Readers {
    pub(crate) fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }
}

/// How many connections help to read `rows` rows.
pub(crate) fn connections_for(rows: usize) -> usize {
    available_threads().min(rows / MIN_ROWS_PER_CONNECTION)
}

/// As many readers as help `connection` to read `rows` rows.
pub(crate) fn open_readers(connection: &Connection, rows: usize) -> Readers {
    let must_stop = Arc::default();
    let connections = (1..connections_for(rows))
        .map_while(|_| open_reader(connection, &must_stop))
        .collect();
    Readers {
        connections,
        must_stop,
    }
}

/// Splits `rowids` over `connection` and `readers`, and returns what `read`
/// made of each part, in storage order.
pub(crate) fn read_parts<P: Send>(
    connection: &Connection,
    readers: Readers,
    rowids: (i64, i64),
    read: impl Fn(&Connection, (i64, i64)) -> Result<P> + Sync,
) -> Result<Vec<P>> {
    let Readers {
        connections,
        must_stop,
    } = readers;
    let mut ranges = split(rowids, connections.len() + 1).into_iter();
    let own_range = ranges.next().unwrap_or(rowids);
    thread::scope(|scope| {
        let read = &read;
        let others = connections
            .into_iter()
            .zip(ranges)
            .map(|(reader, range)| scope.spawn(move || read(&reader, range)))
            .collect::<Vec<_>>();
        let own = read(connection, own_range);
        must_stop.store(own.is_err(), Ordering::Relaxed);
        let others = others
            .into_iter()
            .map(|other| joined_unless_cancelled(other, connection, &must_stop))
            .collect::<Vec<_>>();
        std::iter::once(own).chain(others).collect()
    })
}

/// The result of `reader`, which is told to stop when the read of `connection`
/// is cancelled: only the progress handler of `connection` hears of that.
fn joined_unless_cancelled<T>(
    reader: ScopedJoinHandle<'_, T>,
    connection: &Connection,
    must_stop: &AtomicBool,
) -> T {
    while !reader.is_finished() {
        if !must_stop.load(Ordering::Relaxed) && is_cancelled(connection) {
            must_stop.store(true, Ordering::Relaxed);
        }
        thread::sleep(TIME_BETWEEN_CANCELLATION_CHECKS);
    }
    joined(reader)
}

/// Whether the progress handler of `connection` interrupts a statement that is
/// just long enough to call it.
fn is_cancelled(connection: &Connection) -> bool {
    let steps = "WITH RECURSIVE steps(step) AS (
                     SELECT 1 UNION ALL SELECT step + 1 FROM steps WHERE step < 100)
                 SELECT count(*) FROM steps";
    let counted = connection
        .prepare_cached(steps)
        .and_then(|mut statement| statement.query_row([], |row| row.get::<_, i64>(0)));
    counted.is_err()
}

/// Folds the rows of `scan_id` as [`fold_rows`] does, and adds each part to
/// those before it with `append`.
pub(crate) fn fold_and_merge<P: Send>(
    connection: &Connection,
    table: &str,
    columns: &str,
    scan_id: &str,
    start: impl Fn() -> P + Sync,
    visit: impl Fn(&mut P, &Row<'_>) -> Result<()> + Sync,
    append: impl Fn(&mut P, P) -> Result<()>,
) -> Result<P> {
    let parts = fold_rows(connection, table, columns, scan_id, &start, visit)?;
    let mut parts = parts.into_iter();
    let mut all = parts.next().unwrap_or_else(start);
    parts.try_for_each(|part| append(&mut all, part))?;
    Ok(all)
}

/// Splits the rowids from `first` to `last` into `parts` ranges.
fn split((first, last): (i64, i64), parts: usize) -> Vec<(i64, i64)> {
    let length = last.abs_diff(first) / parts as u64 + 1;
    let starts = (0..parts as u64).map_while(|part| first.checked_add_unsigned(length * part));
    let starts = starts.take_while(|&start| start <= last);
    let end = |start: i64| last.min(start.saturating_add_unsigned(length - 1));
    starts.map(|start| (start, end(start))).collect()
}

/// A second connection with a read transaction that sees the same rows as the
/// [`SharedRead`] of `connection`. `None` without one, or once anybody has
/// committed since.
fn open_reader(connection: &Connection, must_stop: &Arc<AtomicBool>) -> Option<Connection> {
    SHARED_READ.with_borrow(|shared| {
        let (_, watch) = shared
            .as_ref()
            .filter(|(key, _)| *key == connection_key(connection))?;
        open_same_file(connection, |path| {
            let reader = open_read_only(path)?;
            reader.busy_timeout(TIME_TO_WAIT_FOR_HELP)?;
            stop_statements_when(&reader, must_stop);
            fix_state(&reader)?;
            ensure!(watch.has_seen_no_commit());
            Ok(reader)
        })
    })
}

/// Another connection to the database at `path`, with a read transaction that
/// sees what is stored now.
pub(crate) fn begin_reading(path: &str) -> Result<Connection> {
    let reader = open_read_only(path)?;
    fix_state(&reader)?;
    Ok(reader)
}

/// Begins a transaction, and reads, because only the first read fixes what the
/// transaction sees.
fn fix_state(reader: &Connection) -> Result<()> {
    reader.execute_batch("BEGIN DEFERRED TRANSACTION")?;
    reader
        .query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .context("the state of the second connection is not fixed")
}

/// Makes the statements of `connection` fail once `must_stop` is set.
pub(crate) fn stop_statements_when(connection: &Connection, must_stop: &Arc<AtomicBool>) {
    let must_stop = Arc::clone(must_stop);
    let stops = move || must_stop.load(Ordering::Relaxed);
    connection.progress_handler(STEPS_BETWEEN_STOP_CHECKS, Some(stops));
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;

    const ROWS: i64 = 100_000;

    fn database(path: &std::path::Path) -> Result<Connection> {
        let connection = Connection::open(path)?;
        connection.execute_batch(&format!(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE records(scan_id TEXT, id INTEGER, PRIMARY KEY(scan_id, id));
             INSERT INTO records VALUES('other', -1);
             WITH RECURSIVE ids(id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM ids WHERE id < {ROWS})
             INSERT INTO records SELECT 'one', id FROM ids;"
        ))?;
        Ok(connection)
    }

    fn begin(connection: &Connection) -> Result<SharedRead> {
        let watch = CommitWatch::start(connection);
        connection.execute_batch("BEGIN")?;
        Ok(SharedRead::start(connection, watch))
    }

    fn ids(connection: &Connection) -> Result<Vec<Vec<i64>>> {
        let visit = |ids: &mut Vec<i64>, row: &Row<'_>| {
            ids.push(row.get(0)?);
            Ok(())
        };
        fold_rows(connection, "records", "id", "one", Vec::new, visit)
    }

    #[test]
    fn the_parts_hold_every_row_in_storage_order() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let all = (1..=ROWS).collect::<Vec<_>>();
        let connection = database(&directory.path().join("store.db"))?;
        // Nothing tells which state another connection has to see.
        assert_eq!(ids(&connection)?, std::slice::from_ref(&all));
        let shared = begin(&connection)?;
        let parts = ids(&connection)?;
        assert_eq!(parts.len() > 1, cfg!(unix) && available_threads() > 1);
        assert_eq!(parts.concat(), all);
        drop(shared);
        assert_eq!(ids(&connection)?, std::slice::from_ref(&all));
        // No second connection sees a database in memory.
        let connection = database(":memory:".as_ref())?;
        let _shared = begin(&connection)?;
        assert_eq!(ids(&connection)?, [all]);
        Ok(())
    }

    #[test]
    fn ranges_cover_all_rowids_once() {
        assert_eq!(split((1, 10), 3), [(1, 4), (5, 8), (9, 10)]);
        assert_eq!(split((5, 5), 4), [(5, 5)]);
        assert_eq!(
            split((i64::MIN, i64::MAX), 2),
            [(i64::MIN, -1), (0, i64::MAX)]
        );
    }

    // Only Unix can tell that the path still names the file of the connection.
    #[cfg(unix)]
    #[test]
    fn a_second_connection_is_used_only_while_it_sees_the_same_rows() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let writer = database(&path)?;
        let connection = Connection::open(&path)?;
        let another = Connection::open(&path)?;
        let is_open = |connection| open_reader(connection, &Arc::default()).is_some();
        {
            let _shared = begin(&connection)?;
            assert!(is_open(&connection));
            assert!(!is_open(&another));
            // The rows of the scan change, but nothing else that it has.
            writer.execute_batch("UPDATE records SET id=-id WHERE scan_id='one'")?;
            assert!(!is_open(&connection));
            assert_eq!(ids(&connection)?, [(1..=ROWS).collect::<Vec<_>>()]);
        }
        connection.execute_batch("COMMIT")?;

        // The same between the start of the watch and the first read.
        let watch = CommitWatch::start(&connection);
        connection.execute_batch("BEGIN")?;
        writer.execute_batch("UPDATE records SET id=-id WHERE scan_id='one'")?;
        let _shared = SharedRead::start(&connection, watch);
        assert!(!is_open(&connection));
        Ok(())
    }

    #[test]
    fn the_first_failure_in_storage_order_is_reported() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let connection = database(&directory.path().join("store.db"))?;
        let _shared = begin(&connection)?;
        let visit = |(): &mut (), row: &Row<'_>| match row.get::<_, i64>(0)? {
            id if id == 7 || id == ROWS => bail!("row {id}"),
            _ => Ok(()),
        };
        let failure = fold_rows(&connection, "records", "id", "one", || (), visit)
            .err()
            .context("the rows were read")?;
        assert_eq!(failure.to_string(), "row 7");
        Ok(())
    }

    // Without a second connection nothing runs beside the first read.
    #[cfg(unix)]
    #[test]
    fn a_cancellation_after_the_own_part_stops_the_other_connection() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let connection = database(&directory.path().join("store.db"))?;
        let _shared = begin(&connection)?;
        let is_cancelled = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&is_cancelled);
        connection.progress_handler(100, Some(move || cancelled.load(Ordering::Relaxed)));
        let must_stop = Arc::default();
        let readers = Readers {
            connections: vec![open_reader(&connection, &must_stop).context("no reader")?],
            must_stop,
        };
        let own = thread::current().id();
        let stopped = read_parts(&connection, readers, (1, ROWS), |reader, _| {
            if thread::current().id() == own {
                is_cancelled.store(true, Ordering::Relaxed);
                return Ok(());
            }
            let endless = "WITH RECURSIVE steps(step) AS (
                                   SELECT 1 UNION ALL SELECT step + 1 FROM steps)
                               SELECT count(*) FROM steps";
            Ok(reader.query_row(endless, [], |_| Ok(()))?)
        });
        assert!(stopped.is_err());
        Ok(())
    }
}
