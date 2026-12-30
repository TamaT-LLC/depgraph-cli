//! Completes a scan with the graph of an earlier one that it repeats.
//!
//! Nothing here tells whether the units of the scan returned the same results
//! as before; the caller has compared them. The Store checks the rest of what a
//! snapshot is identified by, and that the stored graph is intact.

use std::sync::Arc;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use super::{
    AdapterLogRecord, AnalysisUnitLedgerRecord, CacheLayer, CompletedScanSnapshot, CoverageRecord,
    DiagnosticRecord, Store,
    background_work::BackgroundWork,
    cache::{
        attach_scan_to_snapshot, complete_safe_scan, now, select_latest_successful,
        validate_snapshot_for_layer_on,
    },
    ensure_scan_staging,
    incremental::scan_is_semantic_noop_overlay,
    load_adapter_logs, load_completed_snapshot_record, load_diagnostics,
    parallel_scan::begin_reading,
    read,
    snapshot::{promote_completed_snapshot_with_seal_state, verify_completed_snapshot_seal},
    write_adapter_log,
};

/// A stored graph that a scan repeats, proven intact.
#[derive(Debug)]
pub struct RepeatedSnapshot {
    snapshot_id: String,
    /// The state of the database when the graph was checked.
    checked_at: SeenState,
    pub coverage: CoverageRecord,
    pub diagnostics: Vec<DiagnosticRecord>,
    /// What the units of its scan reached. Only its profiles tell.
    pub semantic_complete_units: u64,
}

/// The state of the database as one connection sees it. SQLite counts the
/// changes for each connection, so the counts of two cannot be compared.
#[derive(Debug)]
struct SeenState {
    connection_id: Arc<()>,
    data_version: i64,
}

impl SeenState {
    fn of(connection_id: &Arc<()>, connection: &Connection) -> Result<Self> {
        Ok(Self {
            connection_id: Arc::clone(connection_id),
            data_version: data_version(connection)?,
        })
    }

    fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.connection_id, &other.connection_id)
            && self.data_version == other.data_version
    }
}

/// A check of a stored graph that runs beside the scan which may repeat it.
/// Dropping it stops the check.
pub struct SealCheck {
    snapshot_id: String,
    /// The state of the database when the check started.
    started_at: SeenState,
    checking: BackgroundWork<()>,
}

impl SealCheck {
    fn covers(&self, snapshot_id: &str, state: &SeenState) -> bool {
        self.snapshot_id == snapshot_id && self.started_at.is_same(state)
    }
}

impl Store {
    /// The current snapshot, if the staging scan would get the same one from
    /// the same results: both scanned the same revision of the same root under
    /// the same health policy, with the same plan and the same units.
    pub fn repeatable_snapshot(&self, scan_id: &str) -> Result<Option<String>> {
        let Some((snapshot_id, source_scan_id)) = repeatable_source(&self.connection, scan_id)?
        else {
            return Ok(None);
        };
        let stored = self.analysis_units(&source_scan_id)?;
        let is_complete = stored
            .iter()
            .all(|unit| unit.status == "completed" && unit.error.is_none());
        let is_planned_again = is_complete
            && stored.into_iter().map(without_outcome).eq(self
                .analysis_units(scan_id)?
                .into_iter()
                .map(without_outcome));
        Ok(is_planned_again.then_some(snapshot_id))
    }

    /// Starts to check, in another thread, that the stored graph of the snapshot
    /// is intact. `None` when there can be no second connection to the Store.
    pub fn start_seal_check(&self, snapshot_id: &str) -> Option<SealCheck> {
        // Taken first, so a write of another connection in the meantime shows.
        let started_at = SeenState::of(&self.connection_id, &self.connection).ok()?;
        let checked_id = snapshot_id.to_owned();
        let checking = BackgroundWork::start(
            "seal-check",
            &self.connection,
            begin_reading,
            move |reader| verify_completed_snapshot_seal(&reader, &checked_id),
        )?;
        Some(SealCheck {
            snapshot_id: snapshot_id.to_owned(),
            started_at,
            checking,
        })
    }

    /// Checks that the stored graph of the snapshot is intact, or takes the
    /// outcome of the check that already runs.
    pub fn verify_repeated_snapshot(
        &self,
        scan_id: &str,
        snapshot_id: &str,
        check: Option<SealCheck>,
    ) -> Result<RepeatedSnapshot> {
        let source_scan_id = source_if_still_current(&self.connection, scan_id, snapshot_id)?
            .context("the snapshot that the scan repeats is not the current one")?;
        let checked_at = SeenState::of(&self.connection_id, &self.connection)?;
        // A check of something else, or of what has changed since, stops here.
        let check = check.filter(|check| check.covers(snapshot_id, &checked_at));
        let is_intact = check.is_some_and(|mut check| check.checking.finish().is_ok());
        if !is_intact {
            // The check may have failed for a reason of its own connection.
            verify_completed_snapshot_seal(&self.connection, snapshot_id)?;
        }
        Ok(RepeatedSnapshot {
            snapshot_id: snapshot_id.to_owned(),
            checked_at,
            coverage: read::load_final_coverage(&self.connection, &source_scan_id)?,
            diagnostics: load_diagnostics(&self.connection, &source_scan_id)?,
            semantic_complete_units: self
                .analysis_coverage(&source_scan_id)?
                .context("the repeated scan has no unit ledger")?
                .semantic_complete_units,
        })
    }

    /// A check of the stored graph as it is now, while nothing can write to the
    /// Store: `check` if that saw it so, or else a new one.
    pub(super) fn check_seal_of_now(
        &self,
        snapshot_id: &str,
        check: Option<SealCheck>,
    ) -> Option<BackgroundWork<()>> {
        let state = SeenState::of(&self.connection_id, &self.connection).ok()?;
        check
            .filter(|check| check.covers(snapshot_id, &state))
            .or_else(|| self.start_seal_check(snapshot_id))
            .map(|check| check.checking)
    }

    /// Completes the staging scan with the snapshot that it repeats, which
    /// stays the current one. The scan keeps its own unit ledger and logs.
    /// `None` when another snapshot has become the current one.
    pub fn finish_repeated_scan(
        &mut self,
        scan_id: &str,
        repeated: &RepeatedSnapshot,
    ) -> Result<Option<CompletedScanSnapshot>> {
        let snapshot_id = repeated.snapshot_id.as_str();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_scan_staging(&tx, scan_id)?;
        if source_if_still_current(&tx, scan_id, snapshot_id)?.is_none() {
            return Ok(None);
        }
        let is_still_verified = SeenState::of(&self.connection_id, &tx)?
            .is_same(&repeated.checked_at)
            && !may_trigger_other_writes(&tx)?;
        // The snapshot has the diagnostics of the scan.
        tx.execute("DELETE FROM diagnostics WHERE scan_id=?1", [scan_id])?;
        let completed_at = now();
        complete_safe_scan(&tx, scan_id, &completed_at)?;
        attach_scan_to_snapshot(&tx, scan_id, snapshot_id, &completed_at)?;
        select_latest_successful(&tx, scan_id)?;
        // The seal is checked below, once nothing more is written.
        promote_completed_snapshot_with_seal_state(&tx, snapshot_id, true)?;
        if !is_still_verified {
            verify_completed_snapshot_seal(&tx, snapshot_id)?;
        }
        tx.commit()?;
        Ok(Some(CompletedScanSnapshot {
            scan_id: scan_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
        }))
    }

    /// Gives the staging scan the graph that it repeats as rows of its own, for
    /// an attempt that is not completed with the stored snapshot after all.
    pub fn restore_repeated_graph(
        &mut self,
        scan_id: &str,
        repeated: &RepeatedSnapshot,
    ) -> Result<()> {
        let snapshot_id = repeated.snapshot_id.as_str();
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        let source = load_completed_snapshot_record(&tx, snapshot_id)?
            .context("the snapshot that the scan repeats has disappeared")?;
        let own_logs = load_adapter_logs(&tx, scan_id)?;
        for table in ["diagnostics", "adapter_logs"] {
            tx.execute(&format!("DELETE FROM {table} WHERE scan_id=?1"), [scan_id])?;
        }
        Self::clone_scan_rows(&tx, source, scan_id)?;
        for log in own_logs {
            write_adapter_log(&tx, scan_id, &log.adapter, &log.stderr, log.truncated)?;
        }
        // Checked again once nothing more is written, so that the graph was the
        // stored one all the while. This path is rare.
        validate_snapshot_for_layer_on(&tx, CacheLayer::Semantic, snapshot_id)?;
        tx.commit()?;
        self.request_background_checkpoint();
        Ok(())
    }

    /// The scan whose rows are the graph of `scan_id`: another one if the scan
    /// was completed with a stored snapshot, otherwise itself. What builds on
    /// the graph of a scan has to name this one.
    pub fn graph_scan_id(&self, scan_id: &str) -> Result<String> {
        let snapshot = match self.alias_snapshot_id(scan_id)? {
            Some(snapshot_id) => load_completed_snapshot_record(&self.connection, &snapshot_id)?,
            None => None,
        };
        Ok(snapshot.map_or_else(|| scan_id.to_owned(), |snapshot| snapshot.scan_id))
    }
}

/// Puts the logs of a scan in the place of those of the scan that it builds on.
pub(super) fn replace_adapter_logs(logs: &mut Vec<AdapterLogRecord>, own: Vec<AdapterLogRecord>) {
    logs.retain(|log| own.iter().all(|own| own.adapter != log.adapter));
    logs.extend(own);
    logs.sort_unstable_by(|left, right| left.adapter.cmp(&right.adapter));
}

/// The current snapshot and its scan, if the staging scan can start from a copy
/// of its graph.
pub(super) fn copyable_source(
    connection: &Connection,
    scan_id: &str,
) -> Result<Option<(String, String)>> {
    let source: Option<(String, String)> = connection
        .query_row(
            "SELECT snapshot.id, source.id
               FROM scans AS scan
               JOIN current_completed_snapshot AS current ON current.singleton=1
               JOIN completed_snapshots AS snapshot ON snapshot.id=current.snapshot_id
               JOIN scans AS source ON source.id=snapshot.scan_id
              WHERE scan.id=?1
                AND snapshot.source_kind='scan'
                AND source.root=scan.root
                AND source.status='completed'
                AND source.project_code_executed=0
                AND source.protocol_version=scan.protocol_version",
            [scan_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match source {
        // An overlay holds only what differs from its parent.
        Some((_, source)) if scan_is_semantic_noop_overlay(connection, &source)? => Ok(None),
        source => Ok(source),
    }
}

/// The current snapshot and its scan, if only the results of the units could
/// tell it from the snapshot of the staging scan.
fn repeatable_source(connection: &Connection, scan_id: &str) -> Result<Option<(String, String)>> {
    let Some((snapshot_id, source_scan_id)) = copyable_source(connection, scan_id)? else {
        return Ok(None);
    };
    let is_repeatable = connection
        .query_row(
            "SELECT 1
               FROM scans AS scan
               JOIN completed_snapshots AS snapshot ON snapshot.id=scan.parent_snapshot_id
               JOIN scans AS source ON source.id=snapshot.scan_id
               JOIN analysis_scan_metadata AS plan ON plan.scan_id=scan.id
               JOIN analysis_scan_metadata AS source_plan ON source_plan.scan_id=source.id
              WHERE scan.id=?1
                AND snapshot.id=?2
                AND snapshot.source_revision IS scan.source_revision
                AND source.health_policy_config_digest IS scan.health_policy_config_digest
                AND source.health_analyzer_version IS scan.health_analyzer_version
                AND source.health_finding_contract_version
                    IS scan.health_finding_contract_version
                AND source_plan.contract_version=plan.contract_version
                AND source_plan.plan_id IS plan.plan_id
                AND source_plan.input_digest IS plan.input_digest",
            [scan_id, &snapshot_id],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    Ok(is_repeatable.then_some((snapshot_id, source_scan_id)))
}

/// The scan of `snapshot_id`, if the staging scan can still repeat it.
fn source_if_still_current(
    connection: &Connection,
    scan_id: &str,
    snapshot_id: &str,
) -> Result<Option<String>> {
    Ok(repeatable_source(connection, scan_id)?
        .filter(|(current, _)| current == snapshot_id)
        .map(|(_, source_scan_id)| source_scan_id))
}

/// Whether a statement on the rows of the staging scan can write others. Those
/// of this module and of the ledger and the logs do not, but a trigger that
/// somebody has added to the database may. The Store has triggers of its own
/// only on the names of snapshots, and these write nothing. The number of
/// changes tells nothing here, because the ledger and the logs change it.
pub(super) fn may_trigger_other_writes(connection: &Connection) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_schema WHERE type='trigger' AND tbl_name<>'snapshot_names'
            UNION ALL
            SELECT 1 FROM sqlite_temp_schema WHERE type='trigger')",
        [],
        |row| row.get(0),
    )?)
}

fn data_version(connection: &Connection) -> Result<i64> {
    Ok(connection.query_row("PRAGMA data_version", [], |row| row.get(0))?)
}

/// What was planned for the unit, whichever scan ran it and however it ended.
fn without_outcome(unit: AnalysisUnitLedgerRecord) -> AnalysisUnitLedgerRecord {
    AnalysisUnitLedgerRecord {
        scan_id: String::new(),
        status: String::new(),
        reused: false,
        error: None,
        ..unit
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use serde_json::{Value, json};

    use super::*;
    use crate::{RetentionVacuumMode, SnapshotRetentionOptions};

    const UNIT_CONTRACT: &str = "depgraph-analysis-unit-v2";

    pub(crate) struct Attempt<'a> {
        root: &'a str,
        revision: &'a str,
        plan_id: &'a str,
        input: &'a str,
    }

    pub(crate) const FIRST: Attempt<'_> = Attempt {
        root: "/fixture",
        revision: "revision",
        plan_id: "plan",
        input: "input",
    };

    fn unit(scan_id: &str, input: &str) -> AnalysisUnitLedgerRecord {
        AnalysisUnitLedgerRecord {
            scan_id: scan_id.into(),
            contract_version: UNIT_CONTRACT.into(),
            unit_id: "unit".into(),
            adapter: "web".into(),
            unit_root: "app".into(),
            stage: "syntax".into(),
            chunk_id: String::new(),
            chunk_index: None,
            chunk_count: None,
            status: "queued".into(),
            reused: false,
            source_paths: vec!["app/index.ts".into()],
            context_paths: vec!["app/index.ts".into()],
            auxiliary_paths: Vec::new(),
            context_fingerprint: Some("context".into()),
            input_fingerprint: Some(input.into()),
            dependency_ids: Vec::new(),
            unknown_dependencies: false,
            error: None,
        }
    }

    /// Starts a scan and plans its one unit.
    pub(crate) fn start(store: &mut Store, scan_id: &str, attempt: &Attempt<'_>) -> Result<()> {
        store.start_scan_with_revision(
            scan_id,
            Path::new(attempt.root),
            false,
            Some(attempt.revision),
        )?;
        store.initialize_analysis_unit_ledger(
            scan_id,
            UNIT_CONTRACT,
            Some(attempt.plan_id),
            Some("digest"),
            &[unit(scan_id, attempt.input)],
        )
    }

    fn finish_unit(store: &mut Store, scan_id: &str, reused: bool) -> Result<()> {
        store.finalize_analysis_unit_ledger(
            scan_id,
            &[AnalysisUnitLedgerRecord {
                status: "completed".into(),
                reused,
                ..unit(scan_id, FIRST.input)
            }],
        )?;
        Ok(())
    }

    pub(crate) fn golden_events(scan_id: &str) -> Result<Vec<Value>> {
        include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson")
            .lines()
            .map(|line| {
                let mut event: Value = serde_json::from_str(line)?;
                event["scan_id"] = json!(scan_id);
                Ok(event)
            })
            .collect()
    }

    fn ingest_graph(store: &mut Store, scan_id: &str) -> Result<()> {
        let events = golden_events(scan_id)?;
        let is_edge = |event: &&Value| event["event"] == "edge_upsert";
        let (edges, others): (Vec<_>, Vec<_>) = events.iter().partition(is_edge);
        store.ingest_events(&others)?;
        store.ingest_events(&edges)
    }

    /// A store whose current snapshot came of the scan `first`.
    fn scanned_store() -> Result<(Store, String)> {
        scan_into(Store::open_in_memory()?)
    }

    pub(crate) fn scan_into(mut store: Store) -> Result<(Store, String)> {
        start(&mut store, "first", &FIRST)?;
        ingest_graph(&mut store, "first")?;
        finish_unit(&mut store, "first", false)?;
        store.finish_scan("first", "completed", None, true)?;
        let snapshot = store.current_snapshot_id()?.context("no snapshot")?;
        Ok((store, snapshot))
    }

    pub(crate) fn count(store: &Store, table: &str, scan_id: &str) -> Result<i64> {
        Ok(store.connection.query_row(
            &format!("SELECT count(*) FROM {table} WHERE scan_id=?1"),
            [scan_id],
            |row| row.get(0),
        )?)
    }

    #[test]
    fn a_repeated_scan_has_the_stored_graph_and_its_own_ledger() -> Result<()> {
        let (mut store, snapshot) = scanned_store()?;
        start(&mut store, "again", &FIRST)?;
        assert_eq!(
            store.repeatable_snapshot("again")?.as_deref(),
            Some(snapshot.as_str())
        );
        let repeated = store.verify_repeated_snapshot("again", &snapshot, None)?;
        finish_unit(&mut store, "again", true)?;
        store.save_adapter_log("again", "web", "own log", false)?;
        let completed = store.finish_repeated_scan("again", &repeated)?;
        assert_eq!(completed.context("not completed")?.snapshot_id, snapshot);

        assert_eq!(store.current_snapshot_id()?, Some(snapshot.clone()));
        assert_eq!(
            store.snapshot_id_for_source("scan", "again")?,
            Some(snapshot)
        );
        let (first, again) = (store.load_snapshot("first")?, store.load_snapshot("again")?);
        assert!(!first.nodes.is_empty());
        assert_eq!(again.nodes, first.nodes);
        assert_eq!(again.coverage, repeated.coverage);
        assert_eq!(again.diagnostics, repeated.diagnostics);
        for table in ["nodes", "sites", "edges", "evidence", "diagnostics"] {
            assert_eq!(count(&store, table, "again")?, 0, "{table}");
        }
        assert_eq!(
            store.analysis_coverage("again")?,
            store.analysis_coverage("first")?
        );
        assert_eq!(store.graph_scan_id("again")?, "first");
        assert_eq!(store.graph_scan_id("first")?, "first");
        let own_log = |adapter: &str, stderr: &str| adapter == "web" && stderr == "own log";
        assert!(
            again
                .adapter_logs
                .iter()
                .any(|log| own_log(&log.adapter, &log.stderr))
        );
        let summary = store.scan_attempt_summary("again")?;
        assert!(summary.adapter_logs.iter().any(|log| log.adapter == "web"));
        assert!(store.analysis_units("again")?[0].reused);
        assert!(!store.analysis_units("first")?[0].reused);
        assert_eq!(store.scan("again")?.context("no scan")?.status, "completed");
        Ok(())
    }

    #[test]
    fn a_scan_of_something_else_repeats_nothing() -> Result<()> {
        let attempts = [
            Attempt {
                root: "/elsewhere",
                ..FIRST
            },
            Attempt {
                revision: "next",
                ..FIRST
            },
            Attempt {
                plan_id: "other",
                ..FIRST
            },
            Attempt {
                input: "edited",
                ..FIRST
            },
        ];
        for attempt in &attempts {
            let (mut store, _) = scanned_store()?;
            start(&mut store, "again", attempt)?;
            assert_eq!(store.repeatable_snapshot("again")?, None);
        }
        let (mut store, snapshot) = scanned_store()?;
        start(&mut store, "next", &attempts[1])?;
        assert!(
            store
                .verify_repeated_snapshot("next", &snapshot, None)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn only_the_latest_repeats_are_kept() -> Result<()> {
        let (mut store, snapshot) = scanned_store()?;
        for scan_id in ["second", "third", "fourth", "fifth"] {
            start(&mut store, scan_id, &FIRST)?;
            let repeated = store.verify_repeated_snapshot(scan_id, &snapshot, None)?;
            finish_unit(&mut store, scan_id, true)?;
            store
                .finish_repeated_scan(scan_id, &repeated)?
                .context("not completed")?;
        }
        store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 2,
            prune_unreferenced_attempts: false,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::None,
        })?;
        for (scan_id, is_kept) in [
            ("first", true),
            ("second", false),
            ("third", false),
            ("fourth", true),
            ("fifth", true),
        ] {
            assert_eq!(store.scan(scan_id)?.is_some(), is_kept, "{scan_id}");
            assert_eq!(!store.analysis_units(scan_id)?.is_empty(), is_kept);
            assert_eq!(
                store.snapshot_id_for_source("scan", scan_id)?.is_some(),
                is_kept
            );
        }
        assert!(!store.load_snapshot("fifth")?.nodes.is_empty());
        assert!(store.verify_snapshot_integrity(&snapshot)?.valid);
        Ok(())
    }

    #[test]
    fn a_damaged_graph_is_not_repeated() -> Result<()> {
        let (mut store, snapshot) = scanned_store()?;
        start(&mut store, "again", &FIRST)?;
        store.connection.execute_batch(
            "UPDATE nodes SET raw_json=replace(raw_json, '\"kind\"', '\"kinds\"')",
        )?;
        assert!(
            store
                .verify_repeated_snapshot("again", &snapshot, None)
                .is_err()
        );
        Ok(())
    }

    // Only Unix can tell that the path still names the file of the connection.
    #[cfg(unix)]
    #[test]
    fn a_check_beside_the_scan_finds_the_same_as_one_after_it() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let (mut store, snapshot) = scan_into(Store::open(&path)?)?;
        start(&mut store, "again", &FIRST)?;
        let start_check = |store: &Store| store.start_seal_check(&snapshot).context("no check");
        let verify = |store: &Store, check| {
            store
                .verify_repeated_snapshot("again", &snapshot, Some(check))
                .map(|repeated| repeated.checked_at.data_version)
        };
        // What the scan itself writes does not matter.
        let check = start_check(&store)?;
        store.save_adapter_log("again", "web", "log", false)?;
        let verified_at = verify(&store, check)?;
        drop(start_check(&store)?);

        // Another connection writes after the check has started.
        let other = Connection::open(&path)?;
        let check = start_check(&store)?;
        other.execute_batch("CREATE TABLE unrelated(id)")?;
        assert_ne!(verify(&store, check)?, verified_at);
        let check = start_check(&store)?;
        other.execute_batch(
            "UPDATE nodes SET raw_json=replace(raw_json, '\"kind\"', '\"kinds\"')",
        )?;
        assert!(verify(&store, check).is_err());
        // A check of another snapshot, or of another connection, says nothing.
        let state = |of: &Store| SeenState::of(&of.connection_id, &of.connection);
        assert!(start_check(&store)?.covers(&snapshot, &state(&store)?));
        assert!(!start_check(&store)?.covers("another", &state(&store)?));
        let same_file = Store::open(&path)?;
        let mut foreign = state(&same_file)?;
        foreign.data_version = state(&store)?.data_version;
        assert!(!start_check(&store)?.covers(&snapshot, &foreign));
        // The next check sees the damage itself.
        assert!(verify(&store, start_check(&store)?).is_err());
        assert!(
            Store::open_in_memory()?
                .start_seal_check(&snapshot)
                .is_none()
        );
        Ok(())
    }

    /// Has the graph of the scan `first` changed after each `event` on the table.
    fn add_trigger(store: &Store, kind: &str, event: &str, table: &str) -> Result<()> {
        Ok(store.connection.execute_batch(&format!(
            "CREATE {kind} TRIGGER change_graph AFTER {event} ON main.{table}
             BEGIN
               UPDATE nodes SET display_name='changed' WHERE scan_id='first';
             END;",
        ))?)
    }

    #[test]
    fn a_graph_that_a_trigger_changes_meanwhile_is_not_repeated() -> Result<()> {
        // The scan writes its log before it is completed, and the others then.
        for (kind, event, table) in [
            ("", "INSERT", "adapter_logs"),
            ("TEMP", "INSERT", "adapter_logs"),
            ("", "INSERT", "snapshot_sources"),
            ("TEMP", "INSERT", "snapshot_sources"),
            ("", "UPDATE", "current_successful"),
            ("", "UPDATE", "current_completed_snapshot"),
        ] {
            let (mut store, snapshot) = scanned_store()?;
            start(&mut store, "again", &FIRST)?;
            let repeated = store.verify_repeated_snapshot("again", &snapshot, None)?;
            add_trigger(&store, kind, event, table)?;
            store.save_adapter_log("again", "web", "own log", false)?;
            let outcome = store.finish_repeated_scan("again", &repeated);
            assert!(outcome.is_err(), "{kind} {event} {table}");
            assert_eq!(store.scan("again")?.context("no scan")?.status, "staging");
            assert_eq!(store.snapshot_id_for_source("scan", "again")?, None);
        }
        Ok(())
    }

    #[test]
    fn a_trigger_that_changes_nothing_stops_no_repeated_scan() -> Result<()> {
        let (mut store, snapshot) = scanned_store()?;
        assert!(!may_trigger_other_writes(&store.connection)?);
        start(&mut store, "again", &FIRST)?;
        let repeated = store.verify_repeated_snapshot("again", &snapshot, None)?;
        add_trigger(&store, "", "DELETE", "snapshot_sources")?;
        assert!(may_trigger_other_writes(&store.connection)?);
        let completed = store.finish_repeated_scan("again", &repeated)?;
        assert_eq!(completed.context("not completed")?.snapshot_id, snapshot);
        Ok(())
    }

    #[test]
    fn a_graph_that_a_trigger_changes_meanwhile_is_not_restored() -> Result<()> {
        for (event, table) in [
            ("DELETE", "adapter_logs"),
            ("INSERT", "nodes"),
            ("UPDATE", "scans"),
            ("INSERT", "adapter_logs"),
        ] {
            let (mut store, snapshot) = scanned_store()?;
            start(&mut store, "again", &FIRST)?;
            store.save_adapter_log("again", "web", "own log", false)?;
            let repeated = store.verify_repeated_snapshot("again", &snapshot, None)?;
            add_trigger(&store, "", event, table)?;
            let outcome = store.restore_repeated_graph("again", &repeated);
            assert!(outcome.is_err(), "{event} {table}");
            assert_eq!(count(&store, "nodes", "again")?, 0, "{event} {table}");
            assert_eq!(count(&store, "adapter_logs", "again")?, 1);
            assert!(store.verify_snapshot_integrity(&snapshot)?.valid);
        }
        Ok(())
    }

    #[test]
    fn only_a_staging_scan_gets_the_graph_back() -> Result<()> {
        let (mut store, snapshot) = scanned_store()?;
        start(&mut store, "again", &FIRST)?;
        let repeated = store.verify_repeated_snapshot("again", &snapshot, None)?;
        store.save_adapter_log("again", "web", "own log", false)?;
        let rows = |store: &Store| -> Result<Vec<i64>> {
            ["diagnostics", "adapter_logs", "nodes"]
                .iter()
                .flat_map(|table| ["first", "again"].map(|scan_id| count(store, table, scan_id)))
                .collect()
        };
        let before = rows(&store)?;
        assert!(count(&store, "diagnostics", "first")? > 0);
        assert!(count(&store, "adapter_logs", "again")? > 0);
        assert!(store.restore_repeated_graph("first", &repeated).is_err());
        assert_eq!(rows(&store)?, before);
        assert!(store.verify_snapshot_integrity(&snapshot)?.valid);

        // A copy that fails takes nothing away either.
        store.connection.execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON edges
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )?;
        assert!(store.restore_repeated_graph("again", &repeated).is_err());
        assert_eq!(rows(&store)?, before);
        Ok(())
    }

    #[test]
    fn a_restored_graph_is_that_of_a_scan_that_was_not_repeated() -> Result<()> {
        let snapshot_of_second_scan = |is_restored: bool| -> Result<Option<String>> {
            let (mut store, snapshot) = scanned_store()?;
            start(&mut store, "again", &FIRST)?;
            if is_restored {
                store.save_adapter_log("again", "web", "log", false)?;
                let repeated = store.verify_repeated_snapshot("again", &snapshot, None)?;
                store.restore_repeated_graph("again", &repeated)?;
            } else {
                ingest_graph(&mut store, "again")?;
            }
            finish_unit(&mut store, "again", true)?;
            store.finish_scan("again", "completed", None, true)?;
            assert!(count(&store, "nodes", "again")? > 0);
            store.snapshot_id_for_source("scan", "again")
        };
        assert_eq!(
            snapshot_of_second_scan(true)?,
            snapshot_of_second_scan(false)?
        );
        Ok(())
    }
}
