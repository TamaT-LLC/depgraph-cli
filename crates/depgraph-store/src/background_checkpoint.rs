//! Copies the write-ahead log into the database beside the writer.
//!
//! SQLite does this in the commit that makes the log long. For the rows of a
//! large repository that commit waits until gigabytes have reached the disk.
//! While a scan writes, another connection copies the log instead, and the
//! commit only appends to it.

use std::{
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    },
    thread::JoinHandle,
    time::Duration,
};

use anyhow::Result;
use rusqlite::{Connection, OpenFlags};

use crate::{Store, read_cache::open_same_file};

/// The rows that a transaction changes before its commit asks for a copy. They
/// take about the space at which SQLite would copy the log itself.
const CHANGED_ROWS_PER_CHECKPOINT: u64 = 4_096;

/// Once the log is this long, a commit waits until all of it is copied, and the
/// next transaction writes the log from its start again. Without this limit, a
/// writer that never pauses would keep in the log all that it writes.
///
/// A reader that stays in an old transaction keeps the log growing, as it does
/// when SQLite copies the log itself. The commit goes on after one attempt then:
/// a scan must not wait or fail because somebody reads the store.
const MAX_LOG_BYTES: u64 = if cfg!(test) { 1 << 22 } else { 1 << 30 };

/// The rows that commits may add to the log during one copy before they wait
/// for it.
const MAX_ROWS_DURING_COPY: u64 = if cfg!(test) { 1 << 13 } else { 1 << 19 };

/// How long the copier waits when something kept it from copying all of the log.
const RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// SQLite's own limit, in pages of the log.
const DEFAULT_AUTOCHECKPOINT_PAGES: i64 = 1_000;

/// Another connection that copies the log whenever the writer asks for it.
/// Dropping it waits until all of the log is copied.
pub(crate) struct BackgroundCheckpoints {
    copier: Option<(Sender<CopyRequest>, JoinHandle<()>)>,
    progress: Arc<CopyProgress>,
    changes_at_last_request: u64,
}

struct CopyRequest {
    /// The writer's count of changed rows at the commit, if it asks itself.
    changes: Option<u64>,
    /// Hears when the log has been copied.
    waiting: Option<Sender<()>>,
}

#[derive(Default)]
struct CopyProgress {
    /// The length of the log after the last copy, or 0 if the next transaction
    /// writes the log from its start.
    log_bytes: AtomicU64,
    /// The changes that are part of the copy which began last.
    changes: AtomicU64,
}

impl BackgroundCheckpoints {
    /// `None` for a database that no second connection can open, such as one
    /// in memory.
    fn start(writer: &Connection) -> Option<Self> {
        let connection = open_same_file(writer, |path| {
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            Ok(Connection::open_with_flags(path, flags)?)
        })?;
        let page_bytes = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .ok()?;
        let (requests, received) = channel();
        let changes = writer.total_changes();
        let progress = Arc::new(CopyProgress {
            changes: AtomicU64::new(changes),
            ..CopyProgress::default()
        });
        let copier = std::thread::Builder::new()
            .name("depgraph-checkpoint".to_owned())
            .spawn({
                let progress = Arc::clone(&progress);
                move || copy_on_request(&connection, page_bytes, &received, &progress)
            })
            .ok()?;
        Some(Self {
            copier: Some((requests, copier)),
            progress,
            changes_at_last_request: changes,
        })
    }

    fn note_commit(&mut self, writer: &Connection) {
        let changes = writer.total_changes();
        if changes - self.changes_at_last_request < CHANGED_ROWS_PER_CHECKPOINT {
            return;
        }
        let rows_during_copy = self
            .changes_at_last_request
            .saturating_sub(self.progress.changes.load(Ordering::Relaxed));
        let must_wait = self.progress.log_bytes.load(Ordering::Relaxed) >= MAX_LOG_BYTES
            || rows_during_copy >= MAX_ROWS_DURING_COPY;
        self.changes_at_last_request = changes;
        let (waiting, copied) = must_wait.then(channel).unzip();
        if let Some((requests, _)) = &self.copier {
            // Without the copier, closing the store copies the log.
            let _ = requests.send(CopyRequest {
                changes: Some(changes),
                waiting,
            });
        }
        if let Some(copied) = copied {
            let _ = copied.recv();
        }
    }
}

impl Drop for BackgroundCheckpoints {
    fn drop(&mut self) {
        if let Some((requests, copier)) = self.copier.take() {
            drop(requests);
            let _ = copier.join();
        }
    }
}

fn copy_on_request(
    connection: &Connection,
    page_bytes: u64,
    requests: &Receiver<CopyRequest>,
    progress: &CopyProgress,
) {
    let mut is_complete = true;
    loop {
        let next = if is_complete {
            requests.recv().map_err(RecvTimeoutError::from)
        } else {
            requests.recv_timeout(RETRY_INTERVAL)
        };
        let (mut changes, mut waiting) = match next {
            Ok(request) => (request.changes, request.waiting),
            Err(RecvTimeoutError::Timeout) => (None, None),
            Err(RecvTimeoutError::Disconnected) => break,
        };
        // One copy serves every request made so far. Only the last one of the
        // writer can wait, since a writer that waits makes no other.
        for request in requests.try_iter() {
            changes = request.changes.or(changes);
            waiting = request.waiting.or(waiting);
        }
        if let Some(changes) = changes {
            progress.changes.store(changes, Ordering::Relaxed);
        }
        let copied = copy_log(connection);
        is_complete = copied.is_some_and(|(log_pages, copied_pages)| log_pages == copied_pages);
        // After a failure, the length of the log is still at least the last one.
        if let Some((log_pages, _)) = copied {
            // A writer that waits added nothing since: after a full copy, its
            // next transaction writes the log from the start.
            let is_reset = is_complete && waiting.is_some();
            let log_bytes = if is_reset { 0 } else { log_pages * page_bytes };
            progress.log_bytes.store(log_bytes, Ordering::Relaxed);
        }
        if let Some(waiting) = waiting {
            let _ = waiting.send(());
        }
    }
    // Commits that asked for no copy may have made the log longer.
    copy_log(connection);
}

/// Copies what no reader keeps from being copied. Answers with the pages of the
/// log and with those of them that are copied, or `None` if the copy failed.
fn copy_log(connection: &Connection) -> Option<(u64, u64)> {
    let (pages, copied): (i64, i64) = connection
        .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(1)?, row.get(2)?))
        })
        .ok()?;
    // Both are -1 while another connection copies.
    Some((pages.try_into().ok()?, copied.try_into().ok()?))
}

/// A store that leaves copying the write-ahead log to another connection until
/// this is dropped.
#[must_use = "dropping this ends the copying"]
pub struct BackgroundCheckpointing<'a> {
    store: &'a mut Store,
}

impl BackgroundCheckpointing<'_> {
    /// Does what dropping this does, and reports why it failed.
    pub fn stop(self) -> Result<()> {
        self.store.stop_background_checkpoints()
    }
}

impl Deref for BackgroundCheckpointing<'_> {
    type Target = Store;

    fn deref(&self) -> &Store {
        self.store
    }
}

impl DerefMut for BackgroundCheckpointing<'_> {
    fn deref_mut(&mut self) -> &mut Store {
        self.store
    }
}

impl Drop for BackgroundCheckpointing<'_> {
    fn drop(&mut self) {
        let _ = self.store.stop_background_checkpoints();
    }
}

impl Store {
    /// Leaves copying the write-ahead log to another connection, where that is
    /// possible, for as long as the answer lives.
    pub fn with_background_checkpoints(&mut self) -> Result<BackgroundCheckpointing<'_>> {
        let checkpointing = BackgroundCheckpointing { store: self };
        let store = &mut *checkpointing.store;
        store.background_checkpoints = BackgroundCheckpoints::start(&store.connection);
        if store.background_checkpoints.is_some() {
            store.set_autocheckpoint(0)?;
        }
        Ok(checkpointing)
    }

    /// Waits until the log is copied. Commits copy it again from now on.
    pub(crate) fn stop_background_checkpoints(&mut self) -> Result<()> {
        if self.background_checkpoints.take().is_some() {
            self.set_autocheckpoint(DEFAULT_AUTOCHECKPOINT_PAGES)?;
        }
        Ok(())
    }

    fn set_autocheckpoint(&self, pages: i64) -> Result<()> {
        Ok(self
            .connection
            .pragma_update(None, "wal_autocheckpoint", pages)?)
    }

    /// Another connection calls the answer once it has made the log longer, to
    /// have that copied.
    pub(crate) fn log_copy_request(&self) -> impl Fn() + Send + use<> {
        let copier = (self.background_checkpoints.as_ref())
            .and_then(|checkpoints| checkpoints.copier.as_ref())
            .map(|(requests, _)| requests.clone());
        move || {
            if let Some(requests) = &copier {
                let _ = requests.send(CopyRequest {
                    changes: None,
                    waiting: None,
                });
            }
        }
    }

    /// To be called after changes. Does nothing while they are not committed.
    pub(crate) fn request_background_checkpoint(&mut self) {
        if let Some(checkpoints) = &mut self.background_checkpoints
            && self.connection.is_autocommit()
        {
            checkpoints.note_commit(&self.connection);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn autocheckpoint(store: &Store) -> Result<i64> {
        Ok(store
            .connection
            .query_row("PRAGMA wal_autocheckpoint", [], |row| row.get(0))?)
    }

    fn write_rows(store: &mut Store) -> Result<()> {
        let transaction = store.connection.transaction()?;
        for _ in 0..CHANGED_ROWS_PER_CHECKPOINT {
            transaction.execute("INSERT INTO rows_of_test VALUES (?1)", ["x".repeat(1_000)])?;
        }
        transaction.commit()?;
        Ok(())
    }

    // Only Unix can tell that the path still names the file of the writer.
    #[cfg(unix)]
    #[test]
    fn the_log_is_copied_beside_the_writer_and_by_commits_afterwards() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path)?;
        let limit = autocheckpoint(&store)?;
        assert_eq!(limit, DEFAULT_AUTOCHECKPOINT_PAGES);
        store
            .connection
            .execute_batch("CREATE TABLE rows_of_test(value TEXT)")?;
        let size_before = std::fs::metadata(&path)?.len();

        let mut checkpointing = store.with_background_checkpoints()?;
        assert_eq!(autocheckpoint(&checkpointing)?, 0);
        write_rows(&mut checkpointing)?;
        assert_eq!(std::fs::metadata(&path)?.len(), size_before);
        checkpointing.request_background_checkpoint();
        checkpointing.stop()?;

        assert!(std::fs::metadata(&path)?.len() > size_before);
        assert_eq!(autocheckpoint(&store)?, limit);
        Ok(())
    }

    #[test]
    fn a_writer_that_never_pauses_does_not_keep_all_its_writes_in_the_log() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path)?;
        store
            .connection
            .execute_batch("CREATE TABLE rows_of_test(value TEXT)")?;
        let mut checkpointing = store.with_background_checkpoints()?;
        for _ in 0..16 {
            write_rows(&mut checkpointing)?;
            checkpointing.request_background_checkpoint();
        }
        let log_bytes = std::fs::metadata(directory.path().join("store.db-wal"))?.len();
        checkpointing.stop()?;
        let database_bytes = std::fs::metadata(&path)?.len();
        assert!(
            log_bytes < database_bytes / 2,
            "{log_bytes} of {database_bytes}"
        );
        Ok(())
    }

    // Only Unix can tell that the path still names the file of the writer.
    #[cfg(unix)]
    #[test]
    fn a_scan_that_is_given_up_ends_the_copying() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = Store::open(directory.path().join("store.db"))?;
        drop(store.with_background_checkpoints()?);
        assert!(store.background_checkpoints.is_none());
        assert_eq!(autocheckpoint(&store)?, DEFAULT_AUTOCHECKPOINT_PAGES);
        Ok(())
    }

    #[test]
    fn a_store_in_memory_keeps_its_commits_as_they_are() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let checkpointing = store.with_background_checkpoints()?;
        assert!(checkpointing.background_checkpoints.is_none());
        checkpointing.stop()
    }
}
