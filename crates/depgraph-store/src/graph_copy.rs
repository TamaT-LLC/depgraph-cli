//! Gives a staging scan the graph rows of the scan before it.
//!
//! Most scans find most of the graph as it was. Copying the rows of the current
//! snapshot costs less than writing the same rows from the results of the
//! units, and it can go on while the units run. The copy is committed as soon as
//! it is whole, so that the log reaches the database while units still run. In
//! the end the scan replaces what differs, in one transaction. A scan that needs
//! all rows of its own after all removes the copy.

use anyhow::{Context, Result, ensure};
use depgraph_protocol::GraphEventKind;
use rusqlite::{Connection, OpenFlags, params};
use std::{
    fs::File,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use super::{
    STORE_CACHE_SIZE_KIB, SealCheck, Store,
    background_work::BackgroundWork,
    cache::clone_graph_rows,
    ensure_scan_staging,
    incremental::delete_ids,
    repeated_scan::{copyable_source, may_trigger_other_writes},
    schema::configure_writing_connection,
};

/// The secondary indexes of the edges take keys at random places. They have to
/// fit the page cache, or each key costs a read and later a write.
const CACHE_SIZE_KIB: i64 = 256 * 1024;
/// How long the log may grow before it is written to the disk.
const LOG_SYNC_INTERVAL: Duration = Duration::from_millis(500);

/// The tables of a graph. An edge refers to its site, so it is deleted first.
pub(crate) const GRAPH_TABLES: [&str; 4] = ["edges", "sites", "evidence", "nodes"];

/// The rows of the graph of a snapshot, on their way into a staging scan. The
/// Store that they are copied from cannot write until all of them are stored.
///
/// Dropping it stops the copy, but only [`Store::remove_graph_copy`] removes
/// rows that are already stored.
pub struct GraphCopy {
    storing: BackgroundWork<()>,
    scan_id: String,
    /// Tells whether the graph was intact when it was copied. What has become of
    /// it since says nothing about the copy.
    source_check: BackgroundWork<()>,
}

/// One transaction that makes a copied graph the graph of its scan. Dropping it
/// leaves the copy as it was.
pub struct GraphUpdate<'a> {
    store: &'a mut Store,
    scan_id: &'a str,
}

impl Store {
    /// The current snapshot, if its graph can be copied for the staging scan:
    /// it came of a scan of the same root whose graph is in rows of its own.
    pub fn copyable_snapshot(&self, scan_id: &str) -> Result<Option<String>> {
        Ok(copyable_source(&self.connection, scan_id)?.map(|(snapshot_id, _)| snapshot_id))
    }

    /// Starts to copy, in another thread, the nodes, sites and edges of
    /// [`Self::copyable_snapshot`], and the evidence of the last two, into the
    /// staging scan. From now on this Store cannot write. `None` when there can
    /// be no second connection to it. If `check` saw the graph that is copied, no
    /// other check of it runs.
    pub fn start_graph_copy(
        &self,
        scan_id: &str,
        snapshot_id: &str,
        check: Option<SealCheck>,
    ) -> Result<Option<GraphCopy>> {
        let (_, source_scan_id) = copyable_source(&self.connection, scan_id)?
            .filter(|(copyable, _)| copyable == snapshot_id)
            .context("the snapshot cannot be copied")?;
        ensure!(
            !may_trigger_other_writes(&self.connection)?,
            "a trigger may change the graph while it is copied"
        );
        let mut source_check = None;
        let begin_copying = |path: &str| {
            let connection = begin_writing(path)?;
            // Nothing else can write until the copy is stored, or add a trigger.
            ensure!(!may_trigger_other_writes(&self.connection)?);
            let check = self.check_seal_of_now(snapshot_id, check);
            source_check = Some(check.context("the graph cannot be checked")?);
            Ok(connection)
        };
        let copy_log = self.log_copy_request();
        let staging = scan_id.to_owned();
        let store_copy = move |connection: Connection| {
            ensure_scan_staging(&connection, &staging)?;
            writing_log_out(&connection, || {
                clone_graph_rows(&connection, &source_scan_id, &staging)?;
                Ok(connection.execute_batch("COMMIT")?)
            })?;
            copy_log();
            Ok(())
        };
        let storing =
            BackgroundWork::start("graph-copy", &self.connection, begin_copying, store_copy);
        Ok(storing
            .zip(source_check)
            .map(|(storing, source_check)| GraphCopy {
                storing,
                scan_id: scan_id.to_owned(),
                source_check,
            }))
    }

    /// Starts to change what was copied, once all of it is stored. Fails when
    /// nothing proves that the stored graph was intact when it was copied. A copy
    /// is changed only once.
    pub fn update_graph_copy<'a>(&'a mut self, copy: &'a mut GraphCopy) -> Result<GraphUpdate<'a>> {
        copy.storing.finish()?;
        copy.source_check.finish()?;
        self.connection
            .execute_batch("BEGIN IMMEDIATE; PRAGMA defer_foreign_keys=ON")?;
        Ok(GraphUpdate {
            store: self,
            scan_id: &copy.scan_id,
        })
    }

    /// Stops the copy, and removes from the staging scan what it has stored. The
    /// scan has no other nodes, sites and edges.
    pub fn remove_graph_copy(&mut self, copy: &mut GraphCopy) -> Result<()> {
        copy.source_check.stop();
        copy.storing.stop();
        ensure_scan_staging(&self.connection, &copy.scan_id)?;
        // The scan does not count this as a change of its own.
        self.delete_graphs_in_steps(std::slice::from_ref(&copy.scan_id))
    }

    /// Deletes the nodes, sites, edges and evidence of scans that nobody reads,
    /// one table at a time. A single transaction would keep all that it touches
    /// in the log until its end. This way, the log is copied meanwhile. Smaller
    /// steps would write the same pages of the secondary indexes in each of them.
    pub(crate) fn delete_graphs_in_steps(&mut self, scan_ids: &[String]) -> Result<()> {
        self.set_cache_size(CACHE_SIZE_KIB)?;
        let deleted = scan_ids.iter().try_for_each(|scan_id| {
            GRAPH_TABLES.iter().try_for_each(|table| {
                self.connection
                    .prepare_cached(&delete_rows_of_scan(table))?
                    .execute([scan_id])?;
                self.request_background_checkpoint();
                Ok(())
            })
        });
        self.set_cache_size(STORE_CACHE_SIZE_KIB)?;
        deleted
    }

    fn set_cache_size(&self, kib: i64) -> Result<()> {
        Ok(self.connection.pragma_update(None, "cache_size", -kib)?)
    }
}

impl GraphCopy {
    /// Whether [`Store::update_graph_copy`] would not have to wait.
    pub fn is_finished(&self) -> bool {
        self.storing.is_finished() && self.source_check.is_finished()
    }
}

impl GraphUpdate<'_> {
    pub fn store(&mut self) -> &mut Store {
        self.store
    }

    /// Removes copied nodes, sites and edges, each with its evidence. An edge
    /// may lose its site until the commit.
    pub fn remove<'a>(
        &self,
        records: impl IntoIterator<Item = (GraphEventKind, &'a str)>,
    ) -> Result<()> {
        let scan_id = self.scan_id;
        let tx = &self.store.connection;
        for (kind, id) in records {
            let (table, evidence_owner) = match kind {
                GraphEventKind::Node => ("nodes", None),
                GraphEventKind::Site => ("sites", Some("site")),
                GraphEventKind::Edge => ("edges", Some("edge")),
                // Diagnostics are not copied.
                GraphEventKind::Diagnostic => continue,
            };
            delete_ids(tx, table, scan_id, [id])?;
            if let Some(owner) = evidence_owner {
                tx.prepare_cached(
                    "DELETE FROM evidence WHERE scan_id=?1 AND owner_type=?2 AND owner_id=?3",
                )?
                .execute(params![scan_id, owner, id])?;
            }
        }
        Ok(())
    }

    /// Stores the changes. Fails when an edge has lost its site for good.
    pub fn commit(self) -> Result<()> {
        self.store.connection.execute_batch("COMMIT")?;
        self.store.request_background_checkpoint();
        Ok(())
    }
}

impl Drop for GraphUpdate<'_> {
    fn drop(&mut self) {
        if !self.store.connection.is_autocommit() {
            // The connection rolls back by itself after some errors.
            let _ = self.store.connection.execute_batch("ROLLBACK");
        }
    }
}

pub(crate) fn delete_rows_of_scan(table: &str) -> String {
    format!("DELETE FROM {table} WHERE scan_id=?1")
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
    // The commit only appends to the log, and another connection of the Store copies the log.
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

    /// A store in a file with a current snapshot, whose ID comes with it, and a
    /// scan `again`.
    fn store_to_copy(directory: &std::path::Path) -> Result<(Store, String)> {
        let (mut store, snapshot) = scan_into(Store::open(directory.join("store.db"))?)?;
        start(&mut store, "again", &FIRST)?;
        assert_eq!(store.copyable_snapshot("again")?, Some(snapshot.clone()));
        Ok((store, snapshot))
    }

    fn copy_of(store: &Store, snapshot: &str, check: Option<SealCheck>) -> Result<GraphCopy> {
        let copy = store.start_graph_copy("again", snapshot, check)?;
        copy.context("the graph cannot be copied")
    }

    fn copying(directory: &std::path::Path) -> Result<(Store, GraphCopy)> {
        let (store, snapshot) = store_to_copy(directory)?;
        let copy = copy_of(&store, &snapshot, None)?;
        Ok((store, copy))
    }

    const DAMAGE: &str =
        "UPDATE nodes SET display_name='forged ' || display_name WHERE scan_id='first'";
    const REPAIR: &str =
        "UPDATE nodes SET display_name=substr(display_name, 8) WHERE scan_id='first'";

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
    fn a_copy_has_the_rows_of_the_graph() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, mut copy) = copying(directory.path())?;
        store.update_graph_copy(&mut copy)?.commit()?;
        for table in TABLES {
            let copied = rows(&store, table, "again")?;
            assert!(!copied.is_empty(), "{table}");
            assert_eq!(copied, rows(&store, table, "first")?, "{table}");
        }
        assert_eq!(count(&store, "diagnostics", "again")?, 0);
        Ok(())
    }

    #[test]
    fn a_dropped_update_leaves_the_copy_and_nothing_else() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, mut copy) = copying(directory.path())?;
        let mut update = store.update_graph_copy(&mut copy)?;
        update
            .store()
            .save_adapter_log("again", "web", "lost", false)?;
        update.remove([(GraphEventKind::Node, "no such node")])?;
        drop(update);
        assert_eq!(count(&store, "adapter_logs", "again")?, 0);
        assert_eq!(
            rows(&store, "nodes", "again")?,
            rows(&store, "nodes", "first")?
        );

        store.remove_graph_copy(&mut copy)?;
        for table in TABLES {
            assert_eq!(count(&store, table, "again")?, 0, "{table}");
            assert_ne!(count(&store, table, "first")?, 0, "{table}");
        }
        // The scan can store rows of its own.
        store.save_adapter_log("again", "web", "kept", false)
    }

    #[test]
    fn a_copy_that_nobody_waits_for_leaves_the_store_free() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, mut copy) = copying(directory.path())?;
        store.remove_graph_copy(&mut copy)?;
        for table in TABLES {
            assert_eq!(count(&store, table, "again")?, 0, "{table}");
        }
        store.save_adapter_log("again", "web", "kept", false)
    }

    #[test]
    fn a_removed_record_goes_with_its_evidence_and_can_come_back() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, mut copy) = copying(directory.path())?;
        let edge = store.connection.query_row(
            "SELECT id, site_id FROM edges WHERE scan_id='first' AND site_id IS NOT NULL",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        let (edge, site) = (edge.0.as_str(), edge.1.as_str());
        let removed = [(GraphEventKind::Site, site), (GraphEventKind::Edge, edge)];
        let mut update = store.update_graph_copy(&mut copy)?;
        update.remove(removed)?;
        let left = |update: &mut GraphUpdate, owner: &str| -> Result<i64> {
            Ok(update.store().connection.query_row(
                "SELECT count(*) FROM evidence WHERE scan_id='again' AND owner_id=?1",
                [owner],
                |row| row.get(0),
            )?)
        };
        assert_eq!(left(&mut update, edge)?, 0);
        assert_eq!(left(&mut update, site)?, 0);

        let events = golden_events("again")?;
        let of = |key: &str, id: &str| {
            let event = events.iter().find(|event| event[key]["id"] == json!(id));
            event.cloned().context("no such event")
        };
        update
            .store()
            .ingest_events(&[&of("site", site)?, &of("edge", edge)?])?;
        update.commit()?;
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
        let (mut store, mut copy) = copying(directory.path())?;
        let site: String = store.connection.query_row(
            "SELECT site_id FROM edges WHERE scan_id='first' AND site_id IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        let update = store.update_graph_copy(&mut copy)?;
        update.remove([(GraphEventKind::Site, site.as_str())])?;
        assert!(update.commit().is_err());
        store.remove_graph_copy(&mut copy)?;
        assert_eq!(count(&store, "edges", "again")?, 0);
        Ok(())
    }

    #[test]
    fn a_copy_of_a_damaged_graph_is_refused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, snapshot) = store_to_copy(directory.path())?;
        // It is copied while it is damaged, but intact before and afterwards.
        let check = store.start_seal_check(&snapshot);
        let other = Connection::open(directory.path().join("store.db"))?;
        other.execute_batch(DAMAGE)?;
        let mut copy = copy_of(&store, &snapshot, check)?;
        // This waits until the copy is stored.
        other.execute_batch(REPAIR)?;
        store.verify_repeated_snapshot("again", &snapshot, None)?;

        assert!(store.update_graph_copy(&mut copy).is_err());
        store.remove_graph_copy(&mut copy)?;
        assert_eq!(count(&store, "nodes", "again")?, 0);
        Ok(())
    }

    #[test]
    fn what_becomes_of_the_graph_after_the_copy_does_not_matter() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, mut copy) = copying(directory.path())?;
        let intact = rows(&store, "nodes", "first")?;
        store.connection.execute_batch(DAMAGE)?;
        store.update_graph_copy(&mut copy)?.commit()?;
        assert_ne!(rows(&store, "nodes", "first")?, intact);
        assert_eq!(rows(&store, "nodes", "again")?, intact);
        Ok(())
    }

    #[test]
    fn a_check_of_what_is_copied_is_the_only_one() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, snapshot) = store_to_copy(directory.path())?;
        // The Store takes what it writes itself for no change of the graph, so
        // only another check would find it intact.
        store.connection.execute_batch(DAMAGE)?;
        let check = store.start_seal_check(&snapshot);
        assert!(check.is_some());
        store.connection.execute_batch(REPAIR)?;
        let mut copy = copy_of(&store, &snapshot, check)?;
        assert!(store.update_graph_copy(&mut copy).is_err());
        Ok(())
    }

    #[test]
    fn a_graph_that_a_trigger_may_change_is_not_copied() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut store, snapshot) = store_to_copy(directory.path())?;
        store.connection.execute_batch(
            "CREATE TRIGGER change_graph AFTER INSERT ON nodes
             BEGIN
               UPDATE nodes SET display_name='changed' WHERE scan_id='first';
             END",
        )?;
        assert!(store.start_graph_copy("again", &snapshot, None).is_err());
        // The scan can store rows of its own.
        store.save_adapter_log("again", "web", "kept", false)
    }

    #[test]
    fn a_store_in_memory_has_no_second_connection() -> Result<()> {
        let (mut store, snapshot) = scan_into(Store::open_in_memory()?)?;
        start(&mut store, "again", &FIRST)?;
        assert!(store.start_graph_copy("again", &snapshot, None)?.is_none());
        Ok(())
    }
}
