//! The identity that the snapshot of a staging scan will have.

use std::thread;

use anyhow::{Context, Result};
use depgraph_protocol::parallel::{MIN_ITEMS_PER_THREAD, joined, thread_count};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    CoverageRecord, Store, ValidatedScan, read, read_cache::has_moved,
    snapshot::completed_snapshot_identity,
};

/// The identity of a staging scan together with everything that it was
/// computed from.
pub(crate) struct CachedProspectiveIdentity {
    pub(crate) scan: StagedScan,
    pub(crate) state: StoreState,
    pub(crate) identity: SnapshotIdentity,
}

/// The ID of a snapshot and those of its profiles.
type SnapshotIdentity = (String, Vec<String>);

/// What the identity takes from the row of the scan. The mutation count stands
/// for the rows of its graph.
#[derive(PartialEq, Eq)]
pub(crate) struct StagedScan {
    pub(crate) id: String,
    status: String,
    pub(crate) mutation_count: i64,
    pub(crate) parent_snapshot_id: Option<String>,
    pub(crate) source_revision: Option<String>,
}

impl StagedScan {
    fn load(connection: &Connection, scan_id: &str) -> Result<Self> {
        connection
            .prepare_cached(
                "SELECT status, mutation_count, parent_snapshot_id, source_revision
                   FROM scans WHERE id=?1",
            )?
            .query_row([scan_id], |row| {
                Ok(Self {
                    id: scan_id.to_owned(),
                    status: row.get(0)?,
                    mutation_count: row.get(1)?,
                    parent_snapshot_id: row.get(2)?,
                    source_revision: row.get(3)?,
                })
            })
            .optional()?
            .with_context(|| format!("scan {scan_id} was not found"))
    }

    fn identity(&self, connection: &Connection) -> Result<SnapshotIdentity> {
        completed_snapshot_identity(
            connection,
            &self.id,
            None,
            &[],
            self.parent_snapshot_id.as_deref(),
            self.source_revision.as_deref(),
        )
    }
}

/// Changes whenever another connection commits or this one writes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoreState {
    data_version: i64,
    total_changes: u64,
}

impl StoreState {
    pub(crate) fn of(connection: &Connection) -> Result<Self> {
        Ok(Self {
            data_version: connection.query_row("PRAGMA data_version", [], |row| row.get(0))?,
            total_changes: connection.total_changes(),
        })
    }
}

impl Store {
    /// Compute the content-addressed identity a validated scan graph would
    /// receive if it were promoted, without creating a completed snapshot or
    /// changing the current pointer.
    pub fn prospective_scan_snapshot_id(&self, scan_id: &str) -> Result<String> {
        let scan = StagedScan::load(&self.connection, scan_id)?;
        let can_cache = scan.status == "staging" && self.connection.is_autocommit();
        if !can_cache {
            return Ok(scan.identity(&self.connection)?.0);
        }
        let state = StoreState::of(&self.connection)?;
        if let Some(cached) = self.prospective_identity_cache.borrow().as_ref()
            && cached.scan == scan
            && cached.state == state
        {
            return Ok(cached.identity.0.clone());
        }
        let identity = scan.identity(&self.connection)?;
        let snapshot_id = identity.0.clone();
        self.remember_prospective_identity(scan, state, identity);
        Ok(snapshot_id)
    }

    /// Keeps the `identity` of `scan` if the store is known to be as at `state`.
    fn remember_prospective_identity(
        &self,
        scan: StagedScan,
        state: StoreState,
        identity: SnapshotIdentity,
    ) {
        if StoreState::of(&self.connection).is_ok_and(|now| now == state) {
            *self.prospective_identity_cache.borrow_mut() = Some(CachedProspectiveIdentity {
                scan,
                state,
                identity,
            });
        }
    }

    /// Keeps the identity of a scan past a transaction that began `before` and
    /// whose one change is not about the scan or its graph.
    pub(crate) fn keep_prospective_identity_after_one_change(
        &self,
        scan_id: &str,
        mutation_count: i64,
        before: StoreState,
        changes_after: u64,
    ) {
        if before.total_changes.checked_add(1) == Some(changes_after)
            && let Some(cached) = self.prospective_identity_cache.borrow_mut().as_mut()
            && cached.scan.id == scan_id
            && cached.scan.mutation_count == mutation_count
            && cached.state == before
        {
            cached.state.total_changes = changes_after;
        }
    }

    /// [`Self::validate_scan_for_completion`] for a scan that is promoted when
    /// it is valid and `accepts` its coverage. A second connection computes the
    /// identity of its snapshot meanwhile, which [`Self::finish_validated_scan`]
    /// and [`Self::prospective_scan_snapshot_id`] then take over.
    pub fn validate_scan_for_promotion(
        &self,
        scan_id: &str,
        accepts: impl FnOnce(&CoverageRecord) -> bool,
    ) -> Result<ValidatedScan> {
        // Without the identity, whoever needs it computes it and reports why it
        // failed.
        let prepared = self
            .second_reader(scan_id)
            .filter(|_| {
                read::load_final_coverage(&self.connection, scan_id)
                    .is_ok_and(|coverage| accepts(&coverage))
            })
            .zip(StoreState::of(&self.connection).ok());
        let Some((reader, state)) = prepared else {
            return self.validate_scan_for_completion(scan_id);
        };
        let interrupt = reader.connection.get_interrupt_handle();
        let (validation, identity) = thread::scope(|scope| {
            let identity = scope.spawn(move || {
                // One transaction, so that all of it is about the same rows.
                let reader = reader.connection.unchecked_transaction()?;
                let scan = StagedScan::load(&reader, scan_id)?;
                let identity =
                    crate::profiling::run("store-snapshot-identity", || scan.identity(&reader))?;
                Ok::<_, anyhow::Error>((scan, identity))
            });
            let validation = self.validate_scan_for_completion(scan_id);
            if validation.is_err() {
                // The identity may still be finished if this comes between two
                // of its statements.
                interrupt.interrupt();
            }
            (validation, joined(identity))
        });
        let validation = validation?;
        if let Ok((scan, identity)) = identity {
            self.remember_prospective_identity(scan, state, identity);
        }
        Ok(validation)
    }

    /// Another handle that sees the same rows, if `scan_id` has work for two and
    /// the store has a file to open again.
    fn second_reader(&self, scan_id: &str) -> Option<Self> {
        let path = self.connection.path().filter(|path| !path.is_empty())?;
        let is_worthwhile = self.connection.is_autocommit()
            && thread_count(self.some_evidence_rows(scan_id).ok()?) > 1;
        let reader = is_worthwhile.then(|| Self::open_read_only(path).ok())??;
        // The path still names the file of this handle after it was opened.
        (has_moved(&self.connection) == Some(false)).then_some(reader)
    }

    /// The number of evidence rows of `scan_id`, counted up to what two threads
    /// need.
    fn some_evidence_rows(&self, scan_id: &str) -> Result<usize> {
        Ok(self
            .connection
            .prepare_cached(
                "SELECT count(*) FROM (SELECT 1 FROM evidence WHERE scan_id=?1 LIMIT ?2)",
            )?
            .query_row(params![scan_id, 2 * MIN_ITEMS_PER_THREAD], |row| row.get(0))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::identity_tests::stage_fixture;

    const EVIDENCE_ROWS: usize = 3_000;

    /// A valid staging scan with much evidence of the kinds `kinds` in turn.
    fn stage(store: &mut Store, scan_id: &str, kinds: &[&str]) -> Result<()> {
        stage_fixture(store, scan_id)?;
        let transaction = store.connection.transaction()?;
        for ordinal in 0..EVIDENCE_ROWS {
            transaction.execute(
                "INSERT INTO evidence(scan_id,owner_type,owner_id,ordinal,kind,extractor,
                                      extractor_version,path,start_line,start_column,
                                      end_line,end_column,raw_json)
                 SELECT scan_id,'site',id,?2,?3,'fixture','1','src/a.ts',1,1,1,1,'{}'
                   FROM sites WHERE scan_id=?1 ORDER BY id LIMIT 1",
                params![scan_id, 1_000 + ordinal, kinds[ordinal % kinds.len()]],
            )?;
        }
        Ok(transaction.commit()?)
    }

    #[test]
    fn validation_for_promotion_brings_the_identity_of_the_snapshot() -> Result<()> {
        let directory = tempfile::tempdir()?;
        for (scan_id, kinds) in [("plain", &["source"][..]), ("built", &["source", "build"])] {
            let mut store = Store::open(directory.path().join(format!("{scan_id}.db")))?;
            stage(&mut store, scan_id, kinds)?;
            let expected =
                StagedScan::load(&store.connection, scan_id)?.identity(&store.connection)?;
            let validation = store.validate_scan_for_promotion(scan_id, |_| true)?;
            let brought = store
                .prospective_identity_cache
                .borrow()
                .as_ref()
                .map(|cached| cached.identity.clone());
            let is_expected = thread_count(EVIDENCE_ROWS) > 1 && cfg!(unix);
            assert_eq!(brought, is_expected.then(|| expected.clone()));
            let completed = store.finish_validated_scan(validation, true)?;
            assert_eq!(completed.snapshot_id, expected.0);
            assert!(store.verify_snapshot_integrity(&expected.0)?.valid);
        }
        Ok(())
    }

    #[test]
    fn a_scan_that_is_not_accepted_is_validated_without_its_identity() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = Store::open(directory.path().join("store.db"))?;
        stage(&mut store, "scan", &["source"])?;
        let mut sites = 0;
        let validation = store.validate_scan_for_promotion("scan", |coverage| {
            sites = coverage.dependency_sites;
            false
        })?;
        let is_asked = thread_count(EVIDENCE_ROWS) > 1 && cfg!(unix);
        assert_eq!(sites, u64::from(is_asked));
        assert!(store.prospective_identity_cache.borrow().is_none());
        store.finish_validated_scan(validation, true)?;
        Ok(())
    }

    #[test]
    fn a_small_scan_is_validated_alone_beside_the_rows_of_a_large_one() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = Store::open(directory.path().join("store.db"))?;
        stage(&mut store, "large", &["source"])?;
        stage_fixture(&mut store, "small")?;
        for (scan_id, has_work_for_two) in [("large", true), ("small", false)] {
            store.validate_scan_for_promotion(scan_id, |_| true)?;
            let brought = store.prospective_identity_cache.borrow_mut().take();
            let is_expected = has_work_for_two && thread_count(EVIDENCE_ROWS) > 1 && cfg!(unix);
            assert_eq!(brought.is_some(), is_expected, "{scan_id}");
        }
        Ok(())
    }

    #[test]
    fn stores_without_a_file_are_validated_alone() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage(&mut store, "scan", &["source"])?;
        let validation = store.validate_scan_for_promotion("scan", |_| true)?;
        assert!(store.prospective_identity_cache.borrow().is_none());
        store.finish_validated_scan(validation, true)?;
        Ok(())
    }

    #[test]
    fn an_invalid_scan_or_an_unreadable_identity_is_reported_as_before() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = Store::open(directory.path().join("store.db"))?;
        stage(&mut store, "scan", &["source"])?;
        // Only the identity reads this column.
        store
            .connection
            .execute("UPDATE evidence SET raw_json='{'", [])?;
        let validation = store.validate_scan_for_promotion("scan", |_| true)?;
        assert!(store.prospective_identity_cache.borrow().is_none());
        assert!(store.finish_validated_scan(validation, true).is_err());

        store.connection.execute("DELETE FROM nodes", [])?;
        let invalid = |result: Result<ValidatedScan>| match result {
            Ok(_) => panic!("a scan without nodes is invalid"),
            Err(error) => format!("{error:#}"),
        };
        assert_eq!(
            invalid(store.validate_scan_for_promotion("scan", |_| true)),
            invalid(store.validate_scan_for_completion("scan"))
        );
        Ok(())
    }
}
