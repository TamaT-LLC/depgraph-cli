//! Gives a staging scan the graph rows of the scan before it.
//!
//! Most scans find most of the graph as it was. Copying the rows of the current
//! snapshot costs less than writing the same rows from the results of the
//! units, and it can go on while the units run. The rows belong to one
//! transaction of a connection of their own: no reader sees the graph of
//! another scan in a staging one, and a scan that needs all rows of its own
//! after all only drops the copy.

use anyhow::{Context, Result};
use depgraph_protocol::GraphEventKind;
use rusqlite::{Connection, OpenFlags, params};
use std::{
    cell::RefCell,
    fs::File,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use super::{
    STORE_CACHE_SIZE_KIB, SealCheck, Store, background_work::BackgroundWork,
    cache::clone_graph_rows, ensure_scan_staging, incremental::delete_ids,
    repeated_scan::copyable_source, schema::configure_writing_connection,
};

/// The secondary indexes of the edges take keys at random places. They have to
/// fit the page cache, or each key costs a read and later a write.
const CACHE_SIZE_KIB: i64 = 256 * 1024;
/// How long the log may grow before it is written to the disk.
const LOG_SYNC_INTERVAL: Duration = Duration::from_millis(500);

/// The rows of a copied graph, which only [`Self::commit`] keeps.
///
/// The Store that it was made from cannot write until then.
pub struct GraphCopy {
    store: Store,
    scan_id: String,
    snapshot_id: String,
}

/// A copy that is being made. Dropping it stops that and leaves nothing.
pub struct GraphCopying(BackgroundWork<GraphCopy>);

impl Store {
    /// The current snapshot, if its graph can be copied for the staging scan:
    /// it came of a scan of the same root whose graph is in rows of its own.
    pub fn copyable_snapshot(&self, scan_id: &str) -> Result<Option<String>> {
        Ok(copyable_source(&self.connection, scan_id)?.map(|(snapshot_id, _)| snapshot_id))
    }

    /// Starts to copy, in another thread, the nodes, sites and edges of
    /// [`Self::copyable_snapshot`], and the evidence of the last two, into the
    /// staging scan. From now on this Store cannot write. `None` when there can
    /// be no second connection to it.
    pub fn start_graph_copy(
        &self,
        scan_id: &str,
        snapshot_id: &str,
    ) -> Result<Option<GraphCopying>> {
        let (snapshot_id, source_scan_id) = copyable_source(&self.connection, scan_id)?
            .filter(|(copyable, _)| copyable == snapshot_id)
            .context("the snapshot cannot be copied")?;
        let scan_id = scan_id.to_owned();
        let snapshot_roots_json = self.snapshot_roots_json.clone();
        let copy = move |connection: Connection| {
            ensure_scan_staging(&connection, &scan_id)?;
            writing_log_out(&connection, || {
                clone_graph_rows(&connection, &source_scan_id, &scan_id)?;
                // The rows need not wait in memory for the commit.
                Ok(connection.cache_flush()?)
            })?;
            connection.pragma_update(None, "cache_size", -STORE_CACHE_SIZE_KIB)?;
            connection.execute_batch("PRAGMA shrink_memory")?;
            Ok(GraphCopy {
                store: Store {
                    connection,
                    snapshot_roots_json,
                    prospective_identity_cache: RefCell::new(None),
                    health_node_facts: RefCell::new(None),
                    background_checkpoints: None,
                },
                scan_id,
                snapshot_id,
            })
        };
        let copying = BackgroundWork::start("graph-copy", &self.connection, begin_writing, copy);
        Ok(copying.map(GraphCopying))
    }
}

impl GraphCopying {
    /// Whether [`Self::finish`] would not have to wait.
    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    /// Waits until all rows are copied.
    pub fn finish(self) -> Result<GraphCopy> {
        self.0.finish()
    }
}

impl GraphCopy {
    /// The Store as the transaction of the copy sees and changes it.
    pub fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    /// Removes copied nodes, sites and edges, each with its evidence. An edge
    /// may lose its site until the commit.
    pub fn remove<'a>(
        &self,
        records: impl IntoIterator<Item = (GraphEventKind, &'a str)>,
    ) -> Result<()> {
        let connection = &self.store.connection;
        connection.pragma_update(None, "defer_foreign_keys", true)?;
        for (kind, id) in records {
            let (table, evidence_owner) = match kind {
                GraphEventKind::Node => ("nodes", None),
                GraphEventKind::Site => ("sites", Some("site")),
                GraphEventKind::Edge => ("edges", Some("edge")),
                // Diagnostics are not copied.
                GraphEventKind::Diagnostic => continue,
            };
            delete_ids(connection, table, &self.scan_id, [id])?;
            if let Some(owner) = evidence_owner {
                connection
                    .prepare_cached(
                        "DELETE FROM evidence WHERE scan_id=?1 AND owner_type=?2 AND owner_id=?3",
                    )?
                    .execute(params![self.scan_id, owner, id])?;
            }
        }
        Ok(())
    }

    /// Keeps the rows, which `store` can read from now on. Fails when an edge
    /// has lost its site for good, or when the stored graph that was copied is
    /// not intact, of which `check` may tell.
    pub fn commit(self, store: &Store, check: Option<SealCheck>) -> Result<()> {
        store.verify_stored_graph(&self.snapshot_id, check)?;
        self.store.connection.execute_batch("COMMIT")?;
        store.copy_log_in_background();
        Ok(())
    }
}

/// Runs `write` while another thread has the write-ahead log written to the disk
/// as it grows. Nothing can be copied from the log into the database before
/// that, and the system may otherwise start only when the scan waits for it.
/// SQLite keeps no lock on the log itself, so it may be opened and closed here.
fn writing_log_out(connection: &Connection, write: impl FnOnce() -> Result<()>) -> Result<()> {
    let log = connection
        .path()
        .and_then(|path| File::open(format!("{path}-wal")).ok());
    thread::scope(|scope| {
        let (writing, written) = mpsc::channel::<()>();
        if let Some(log) = log {
            scope.spawn(move || {
                while written.recv_timeout(LOG_SYNC_INTERVAL) == Err(RecvTimeoutError::Timeout) {
                    // The commit of the log does not rely on it.
                    let _ = log.sync_data();
                }
            });
        }
        let outcome = write();
        drop(writing);
        outcome
    })
}

/// Opens another connection that has begun to write.
fn begin_writing(path: &str) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)?;
    configure_writing_connection(&connection, CACHE_SIZE_KIB)?;
    // The commit only appends to the log, and the Store copies the log later.
    connection.pragma_update(None, "wal_autocheckpoint", 0)?;
    connection.execute_batch("BEGIN IMMEDIATE")?;
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::repeated_scan::tests::{FIRST, count, golden_events, scan_into, start};

    const TABLES: [&str; 4] = ["nodes", "sites", "edges", "evidence"];

    /// A store in a file with a current snapshot, and a scan `again` that gets a
    /// copy of its graph.
    fn copied(directory: &std::path::Path) -> Result<(Store, GraphCopy)> {
        let (mut store, snapshot) = scan_into(Store::open(directory.join("store.db"))?)?;
        start(&mut store, "again", &FIRST)?;
        assert_eq!(store.copyable_snapshot("again")?, Some(snapshot.clone()));
        let copying = store.start_graph_copy("again", &snapshot)?;
        let copy = copying.context("the graph cannot be copied")?.finish()?;
        Ok((store, copy))
    }

    /// The rows of a scan, without its ID.
    fn rows(store: &Store, table: &str, scan_id: &str) -> Result<Vec<Vec<rusqlite::types::Value>>> {
        let mut select = store.connection.prepare(&format!(
            "SELECT * FROM {table} WHERE scan_id=?1 ORDER BY 2, 3, 4"
        ))?;
        let names = select.column_names();
        let kept = (0..names.len())
            .filter(|index| names[*index] != "scan_id")
            .collect::<Vec<_>>();
        let rows = select.query_map([scan_id], |row| {
            kept.iter().map(|index| row.get(*index)).collect()
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    #[test]
    fn a_copy_is_seen_once_it_is_committed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (store, copy) = copied(directory.path())?;
        for table in TABLES {
            assert_eq!(count(&store, table, "again")?, 0, "{table}");
        }
        copy.commit(&store, None)?;
        for table in TABLES {
            let copied = rows(&store, table, "again")?;
            assert!(!copied.is_empty(), "{table}");
            assert_eq!(copied, rows(&store, table, "first")?, "{table}");
        }
        assert_eq!(count(&store, "diagnostics", "again")?, 0);
        Ok(())
    }

    #[test]
    fn a_dropped_copy_leaves_nothing() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, mut copy) = copied(directory.path())?;
        copy.store()
            .save_adapter_log("again", "web", "lost", false)?;
        drop(copy);
        for table in TABLES.into_iter().chain(["adapter_logs"]) {
            assert_eq!(count(&store, table, "again")?, 0, "{table}");
        }
        // The Store can write again.
        store.save_adapter_log("again", "web", "kept", false)
    }

    #[test]
    fn a_copy_that_nobody_waits_for_leaves_the_store_free() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, snapshot) = scan_into(Store::open(directory.path().join("store.db"))?)?;
        start(&mut store, "again", &FIRST)?;
        drop(store.start_graph_copy("again", &snapshot)?);
        store.save_adapter_log("again", "web", "kept", false)?;
        assert_eq!(count(&store, "nodes", "again")?, 0);
        Ok(())
    }

    #[test]
    fn a_removed_record_goes_with_its_evidence_and_can_come_back() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (store, mut copy) = copied(directory.path())?;
        let edge = store.connection.query_row(
            "SELECT id, site_id FROM edges WHERE scan_id='first' AND site_id IS NOT NULL",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        let (edge, site) = (edge.0.as_str(), edge.1.as_str());
        let removed = [(GraphEventKind::Site, site), (GraphEventKind::Edge, edge)];
        copy.remove(removed)?;
        let left = |copy: &mut GraphCopy, owner: &str| -> Result<i64> {
            Ok(copy.store().connection.query_row(
                "SELECT count(*) FROM evidence WHERE scan_id='again' AND owner_id=?1",
                [owner],
                |row| row.get(0),
            )?)
        };
        assert_eq!(left(&mut copy, edge)?, 0);
        assert_eq!(left(&mut copy, site)?, 0);

        let events = golden_events("again")?;
        let of = |key: &str, id: &str| {
            let event = events.iter().find(|event| event[key]["id"] == json!(id));
            event.cloned().context("no such event")
        };
        copy.store()
            .ingest_events(&[&of("site", site)?, &of("edge", edge)?])?;
        copy.commit(&store, None)?;
        for table in TABLES {
            assert_eq!(
                rows(&store, table, "again")?,
                rows(&store, table, "first")?,
                "{table}"
            );
        }
        Ok(())
    }

    #[test]
    fn an_edge_that_lost_its_site_is_refused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (store, copy) = copied(directory.path())?;
        let site: String = store.connection.query_row(
            "SELECT site_id FROM edges WHERE scan_id='first' AND site_id IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        copy.remove([(GraphEventKind::Site, site.as_str())])?;
        assert!(copy.commit(&store, None).is_err());
        assert_eq!(count(&store, "edges", "again")?, 0);
        Ok(())
    }

    #[test]
    fn a_copy_of_a_damaged_graph_is_refused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, snapshot) = scan_into(Store::open(directory.path().join("store.db"))?)?;
        start(&mut store, "again", &FIRST)?;
        store.connection.execute(
            "UPDATE nodes SET display_name='forged' WHERE scan_id='first'",
            [],
        )?;
        let copying = store.start_graph_copy("again", &snapshot)?;
        let copy = copying.context("the graph cannot be copied")?.finish()?;
        assert!(copy.commit(&store, None).is_err());
        assert_eq!(count(&store, "nodes", "again")?, 0);
        Ok(())
    }

    #[test]
    fn a_store_in_memory_has_no_second_connection() -> Result<()> {
        let (mut store, snapshot) = scan_into(Store::open_in_memory()?)?;
        start(&mut store, "again", &FIRST)?;
        assert!(store.start_graph_copy("again", &snapshot)?.is_none());
        Ok(())
    }
}
