use std::{
    borrow::Cow,
    cell::RefCell,
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use anyhow::{Context, Result, bail};
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod analysis_coverage;
mod analysis_dependency_coverage;
mod build;
mod cache;
mod diff;
mod foreign_keys;
mod health_range;
mod impact_cache;
mod incremental;
mod profile_matrix;
mod profiling;
mod read;
mod read_cache;
mod records;
mod retention;
mod root_notation;
mod runtime;
mod schema;
mod snapshot;
mod validation;

pub use analysis_coverage::aggregate_analysis_coverage;
use build::{
    merge_build_delta, union_coverage, validate_build_union, validate_delta_attempt_metadata,
};
pub use cache::{
    BuildCacheLookup, CACHE_CONTRACT_VERSION, COMPILER_PRECISE_CACHE_MAX_ENTRIES,
    COMPILER_PRECISE_CACHE_MAX_PAYLOAD_BYTES, COMPILER_PRECISE_CACHE_MAX_TOTAL_BYTES,
    CacheEntryCounts, CacheEventRecord, CacheKey, CacheLayer, CacheLookupResult,
    CompilerPreciseCacheLookup, ValidatedScanCacheHit,
};
pub use diff::{
    ChangedRecord, GraphSnapshotDiff, NodeRename, NodeRenameEvidence, RecordDiff, RenameConfidence,
    SNAPSHOT_DIFF_SCHEMA_VERSION, diff_graph_snapshots,
};
pub use health_range::{
    CountingHealthWorkBudget, HEALTH_RANGE_ESTIMATE_PER_EDGE, HEALTH_RANGE_ESTIMATE_PER_GO_PROFILE,
    HEALTH_RANGE_ESTIMATE_PER_SITE, HEALTH_RANGE_ESTIMATE_PER_SUBJECT,
    HEALTH_RANGE_PLAN_CONTRACT_VERSION, HealthGlobalInput, HealthInputIdentity,
    HealthInputSelector, HealthLayer, HealthLedgerUnit, HealthRange, HealthRangeInput,
    HealthRangeLimits, HealthRangePlan, HealthTargetStats, HealthTargetlessSiteFlags,
    HealthWorkBudget, HealthWorkError, RUST_MACRO_SITE_KINDS, RangeSplitReason,
    WEB_IMPORT_SITE_KINDS, health_range_plan_digest, health_range_subject_ids, health_work_error,
    resplit_health_range,
};
pub use impact_cache::{
    IMPACT_QUERY_CACHE_CONTRACT_VERSION, IMPACT_QUERY_CACHE_MAX_ENTRIES,
    IMPACT_QUERY_CACHE_MAX_PAYLOAD_BYTES,
};
pub use incremental::{IncrementalDeltaRecord, IncrementalReplacementScope};
use profile_matrix::refresh_profile_matrix;
pub use profile_matrix::{
    PROFILE_MATRIX_SCHEMA_VERSION, PhaseCoverageRecord, ProfileAxisConflictRecord,
    ProfileCorrelationRecord, ProfileMatrixEntryRecord, ProfileMatrixRecord,
    canonical_effective_input_id, correlation_for_edge, correlation_for_site,
    declared_effective_input_id, declared_parent_profile_id, phase_coverage_for_effective_profile,
    refresh_profile_matrix_view,
};
use read::{
    load_adapter_logs, load_diagnostics, load_edges, load_evidence, load_file_coverage, load_nodes,
    load_profiles, load_scan_attempt_summary, load_scan_topology, load_sites, merge_coverage,
    observed_coverage, topology_from_snapshot,
};
pub use read_cache::enable_read_cache;
pub use records::*;
pub use retention::inspect_store_metadata_read_only;
use root_notation::RootNotations;
pub use runtime::{
    PreparedRuntimeImport, RuntimeEdgeContext, RuntimeImportRecoveryIdentity, RuntimeImportResult,
    RuntimeSessionDelta, RuntimeSessionRecord, runtime_context_for_edge,
};
use schema::{table_exists, table_has_column};
use snapshot::{
    SnapshotSource, backfill_completed_snapshot_seals, backfill_completed_snapshot_seals_v1,
    backfill_completed_snapshot_seals_v2, backfill_completed_snapshots,
    completed_snapshot_identity, completed_snapshot_identity_allowing_pruned_parent,
    completed_snapshot_seal_table_exists, create_and_maybe_promote_scan_snapshot,
    create_completed_snapshot, load_base_snapshot_from_connection,
    load_completed_snapshot_coverage, load_completed_snapshot_from_connection,
    load_completed_snapshot_profiles_from_connection, load_completed_snapshot_record,
    persist_completed_snapshot_seal, promote_completed_snapshot,
    promote_completed_snapshot_with_seal_state, verify_completed_snapshot_seal,
    verify_completed_snapshot_seal_v1, verify_completed_snapshot_seal_v2,
};

pub const STORE_SCHEMA_VERSION: i64 = 20;
pub const MAX_SNAPSHOT_NAMES: usize = 1_024;

#[derive(Debug, thiserror::Error)]
#[error("snapshot name limit exceeded")]
pub struct SnapshotNameLimitExceeded;

const LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION: i64 = 1;
const LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION_V2: i64 = 2;
const COMPLETED_SNAPSHOT_SEAL_VERSION: i64 = 3;
const MAX_PENDING_CANCELLED_SCAN_OPERATIONS: usize = 64;
// This namespace is not a real operation ID and is rejected by attach/release APIs.
const LEGACY_RUNTIME_IMPORT_OWNER_PREFIX: &str =
    "__depgraph_reserved_legacy_runtime_import_owner__:";
// A v17 migration records legacy scan candidates under an identity that can
// never be supplied by an operation. The row is not an ownership assertion:
// it carries zeroed authority fields and must either be adopted from a
// validated completion decision or cancelled by coordinated reconciliation.
const LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX: &str =
    "__depgraph_reserved_legacy_scan_operation_candidate__:";
// Larger pages keep the representative semantic graph's multi-kilobyte rows
// from forcing one B-tree page per row. Existing stores retain their page size.
const STORE_PAGE_SIZE_BYTES: i64 = 16 * 1024;
const STORE_CACHE_SIZE_KIB: i64 = 64 * 1024;
const STORE_READ_ONLY_CACHE_SIZE_KIB: i64 = 32 * 1024;
const STORE_STATEMENT_CACHE_CAPACITY: usize = 64;
const DOCTOR_SUMMARY_MAX_DIAGNOSTIC_GROUPS: usize = 64;
const DOCTOR_SUMMARY_MAX_DIAGNOSTIC_SAMPLES: usize = 5;
const DOCTOR_SUMMARY_MAX_KEY_BYTES: usize = 128;
const DOCTOR_SUMMARY_MAX_TEXT_BYTES: usize = 240;
const DOCTOR_OVERLAY_LAYERS_CTE: &str = "
WITH RECURSIVE
latest_snapshot(
    id, parent_snapshot_id, build_attempt_id, runtime_session_set_json, depth
) AS (
    SELECT seed.id, seed.parent_snapshot_id, seed.build_attempt_id,
           seed.runtime_session_set_json, 0
      FROM (
          SELECT id, parent_snapshot_id, build_attempt_id, runtime_session_set_json
            FROM completed_snapshots
           WHERE scan_id=?1 AND status='completed'
           ORDER BY julianday(created_at) DESC, rowid DESC
           LIMIT 1
      ) AS seed
    UNION ALL
    SELECT parent.id, parent.parent_snapshot_id, parent.build_attempt_id,
           parent.runtime_session_set_json, child.depth + 1
      FROM completed_snapshots AS parent
      JOIN latest_snapshot AS child ON parent.id=child.parent_snapshot_id
),
build_layers(build_attempt_id, depth) AS (
    SELECT build_attempt_id, MAX(depth)
      FROM latest_snapshot
     WHERE build_attempt_id IS NOT NULL
     GROUP BY build_attempt_id
),
runtime_layers(session_id) AS (
    SELECT DISTINCT CAST(item.value AS TEXT)
      FROM latest_snapshot AS snapshot
      JOIN json_each(snapshot.runtime_session_set_json) AS item
     WHERE snapshot.depth=0
)";
const DOCTOR_EFFECTIVE_DIAGNOSTICS_CTE: &str = ",
diagnostic_candidates(
    id, severity, code, message, path, adapter, source_rank, layer_depth, ordinal
) AS (
    SELECT id, severity, code, message, path, adapter, 0, 0, ordinal
      FROM diagnostics
     WHERE scan_id=?1
    UNION ALL
    SELECT COALESCE(json_extract(item.value, '$.id'), 'unknown'),
           COALESCE(json_extract(item.value, '$.severity'), 'warning'),
           COALESCE(json_extract(item.value, '$.code'), 'unknown'),
           COALESCE(json_extract(item.value, '$.message'), 'unknown diagnostic'),
           json_extract(item.value, '$.path'),
           json_extract(item.value, '$.adapter'),
           1,
           layers.depth,
           CAST(item.key AS INTEGER)
      FROM build_layers AS layers
      JOIN build_attempts AS attempts ON attempts.id=layers.build_attempt_id
      JOIN json_each(attempts.delta_json, '$.diagnostics') AS item
     WHERE attempts.status='completed' AND attempts.delta_json IS NOT NULL
    UNION ALL
    SELECT COALESCE(json_extract(diagnostic.raw_json, '$.id'), 'unknown'),
           COALESCE(json_extract(diagnostic.raw_json, '$.severity'), 'warning'),
           COALESCE(json_extract(diagnostic.raw_json, '$.code'), 'unknown'),
           COALESCE(json_extract(diagnostic.raw_json, '$.message'), 'unknown diagnostic'),
           json_extract(diagnostic.raw_json, '$.path'),
           json_extract(diagnostic.raw_json, '$.adapter'),
           2,
           0,
           diagnostic.ordinal
      FROM runtime_layers AS layers
      JOIN runtime_diagnostics AS diagnostic ON diagnostic.session_id=layers.session_id
),
effective_diagnostics(
    id, severity, code, message, path, adapter, source_rank, layer_depth, ordinal
) AS (
    SELECT id, MIN(severity), MIN(code), MIN(message), MIN(path), MIN(adapter),
           MIN(source_rank), MIN(layer_depth), MIN(ordinal)
      FROM diagnostic_candidates
     GROUP BY id
)";

/// Recursive CTEs that resolve the layers of one completed snapshot (`?1`):
/// the snapshot itself, its build and runtime overlays, and the semantic
/// no-op scans it inherits from. Paged node reads share them so that every
/// projection walks the layers exactly as the canonical loader does.
macro_rules! completed_snapshot_layers_sql {
    () => {
        r#"
WITH RECURSIVE
snapshot_records(
    id, parent_snapshot_id, scan_parent_snapshot_id, scan_id, source_kind,
    build_attempt_id, runtime_session_set_json, scan_exists,
    semantic_noop, follow_parent
) AS (
    SELECT snapshot.id, snapshot.parent_snapshot_id, scan.parent_snapshot_id,
           snapshot.scan_id, snapshot.source_kind, snapshot.build_attempt_id,
           snapshot.runtime_session_set_json, scan.id IS NOT NULL,
           CASE
               WHEN snapshot.build_attempt_id IS NULL
                AND snapshot.runtime_session_set_json='[]'
                AND scan.parent_snapshot_id IS NOT NULL
                AND (SELECT COUNT(*) FROM profiles WHERE scan_id=snapshot.scan_id)=0
                AND (SELECT COUNT(*) FROM incremental_deltas
                      WHERE scan_id=snapshot.scan_id AND status='applied')=1
               THEN 1
               ELSE 0
           END,
           CASE
               WHEN snapshot.source_kind IN ('build', 'runtime') THEN 1
               WHEN snapshot.build_attempt_id IS NULL
                AND snapshot.runtime_session_set_json='[]'
                AND scan.parent_snapshot_id IS NOT NULL
                AND (SELECT COUNT(*) FROM profiles WHERE scan_id=snapshot.scan_id)=0
                AND (SELECT COUNT(*) FROM incremental_deltas
                      WHERE scan_id=snapshot.scan_id AND status='applied')=1
               THEN 1
               ELSE 0
           END
      FROM completed_snapshots AS snapshot
      LEFT JOIN scans AS scan ON scan.id=snapshot.scan_id
     WHERE snapshot.status='completed'
),
snapshot_layers(
    id, parent_snapshot_id, scan_parent_snapshot_id, scan_id, source_kind,
    build_attempt_id, runtime_session_set_json, scan_exists,
    semantic_noop, follow_parent, depth, visited_path, cycle
) AS (
    SELECT record.id, record.parent_snapshot_id, record.scan_parent_snapshot_id,
           record.scan_id, record.source_kind, record.build_attempt_id,
           record.runtime_session_set_json, record.scan_exists,
           record.semantic_noop, record.follow_parent, 0,
           char(31) || record.id || char(31), 0
      FROM snapshot_records AS record
     WHERE record.id=?1
    UNION ALL
    SELECT parent.id, parent.parent_snapshot_id, parent.scan_parent_snapshot_id,
           parent.scan_id, parent.source_kind, parent.build_attempt_id,
           parent.runtime_session_set_json, parent.scan_exists,
           parent.semantic_noop, parent.follow_parent, child.depth + 1,
           child.visited_path || parent.id || char(31),
           instr(
               child.visited_path,
               char(31) || parent.id || char(31)
           ) > 0
      FROM snapshot_layers AS child
      JOIN snapshot_records AS parent ON parent.id=child.parent_snapshot_id
     WHERE child.follow_parent=1 AND child.cycle=0
),
applicable_build_layers AS (
    SELECT layer.*
      FROM snapshot_layers AS layer
     WHERE layer.build_attempt_id IS NOT NULL
       AND NOT EXISTS (
           SELECT 1
             FROM snapshot_layers AS parent
            WHERE parent.depth=layer.depth + 1
              AND parent.build_attempt_id=layer.build_attempt_id
       )
),
runtime_layer_sessions(layer_depth, session_id, session_ordinal) AS (
    SELECT layer.depth, CAST(session.value AS TEXT), CAST(session.key AS INTEGER)
      FROM snapshot_layers AS layer
      JOIN json_each(layer.runtime_session_set_json) AS session
     WHERE NOT EXISTS (
           SELECT 1
             FROM snapshot_layers AS parent
             JOIN json_each(parent.runtime_session_set_json) AS inherited
            WHERE parent.depth=layer.depth + 1
              AND inherited.type='text'
              AND inherited.value=session.value
       )
),
"#
    };
}

pub(crate) fn verify_snapshot_integrity_on(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<SnapshotIntegrityRecord> {
    let record = load_completed_snapshot_record(connection, snapshot_id)?
        .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
    let (observed_id, observed_profiles) = completed_snapshot_identity_allowing_pruned_parent(
        connection,
        &record.scan_id,
        record.build_attempt_id.as_deref(),
        &record.runtime_session_ids,
        record.parent_snapshot_id.as_deref(),
        record.source_revision.as_deref(),
    )?;
    let mut reasons = Vec::new();
    if observed_id != record.id {
        reasons.push("content_digest_mismatch".to_owned());
    }
    if observed_profiles != record.profile_ids {
        reasons.push("profile_set_mismatch".to_owned());
    }
    if record.status != "completed" {
        reasons.push("snapshot_not_completed".to_owned());
    }
    if record.build_attempt_id.is_none()
        && record.runtime_session_ids.is_empty()
        && incremental::scan_is_semantic_noop_overlay(connection, &record.scan_id)?
    {
        let mut parent_id = record
            .parent_snapshot_id
            .clone()
            .context("semantic no-op overlay integrity has no parent")?;
        let mut visited = BTreeSet::from([record.id.clone()]);
        let mut parent_invalid = false;
        loop {
            if !visited.insert(parent_id.clone()) {
                parent_invalid = true;
                break;
            }
            let parent = load_completed_snapshot_record(connection, &parent_id)?
                .with_context(|| format!("completed snapshot {parent_id} was not found"))?;
            let (parent_observed_id, parent_observed_profiles) =
                completed_snapshot_identity_allowing_pruned_parent(
                    connection,
                    &parent.scan_id,
                    parent.build_attempt_id.as_deref(),
                    &parent.runtime_session_ids,
                    parent.parent_snapshot_id.as_deref(),
                    parent.source_revision.as_deref(),
                )?;
            if parent_observed_id != parent.id
                || parent_observed_profiles != parent.profile_ids
                || parent.status != "completed"
            {
                parent_invalid = true;
                break;
            }
            if parent.build_attempt_id.is_some()
                || !parent.runtime_session_ids.is_empty()
                || !incremental::scan_is_semantic_noop_overlay(connection, &parent.scan_id)?
            {
                break;
            }
            parent_id = parent
                .parent_snapshot_id
                .context("semantic no-op overlay integrity has no parent")?;
        }
        if parent_invalid {
            reasons.push("parent_integrity_mismatch".to_owned());
        }
    }
    Ok(SnapshotIntegrityRecord {
        snapshot_id: record.id.clone(),
        valid: reasons.is_empty(),
        expected_id: record.id,
        observed_id,
        reasons,
    })
}

fn default_condition_json() -> &'static str {
    static DEFAULT: OnceLock<String> = OnceLock::new();
    DEFAULT
        .get_or_init(|| {
            serde_json::to_string(&json!({"op":"all","conditions":[]}))
                .expect("default condition JSON is always serializable")
        })
        .as_str()
}

pub(crate) fn configure_read_only_connection(connection: &Connection) -> Result<()> {
    connection.execute_batch("PRAGMA temp_store = MEMORY;")?;
    connection.pragma_update(None, "cache_size", -STORE_READ_ONLY_CACHE_SIZE_KIB)?;
    connection.set_prepared_statement_cache_capacity(STORE_STATEMENT_CACHE_CAPACITY);
    Ok(())
}

struct CachedProspectiveIdentity {
    scan_id: String,
    mutation_count: i64,
    parent_snapshot_id: Option<String>,
    source_revision: Option<String>,
    data_version: i64,
    expected_total_changes: u64,
    snapshot_id: String,
    profile_ids: Vec<String>,
}

pub struct Store {
    connection: Connection,
    snapshot_roots_json: Option<String>,
    prospective_identity_cache: RefCell<Option<CachedProspectiveIdentity>>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create store directory {}", parent.display())
            })?;
        }
        let connection = Connection::open(path.as_ref())
            .with_context(|| format!("failed to open SQLite store {}", path.as_ref().display()))?;
        let mut store = Self {
            connection,
            snapshot_roots_json: None,
            prospective_identity_cache: RefCell::new(None),
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_read_only_with_schema_range(path, STORE_SCHEMA_VERSION, STORE_SCHEMA_VERSION)
    }

    /// Open a read-only handle for semantic validation immediately before a
    /// writer migration. Schema 15 is the oldest compatible layout because it
    /// introduced the completed-snapshot seals required by this read path; the
    /// later operation-ownership migrations do not change snapshot semantics.
    pub fn open_read_only_for_migration(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_read_only_with_schema_range(path, 15, STORE_SCHEMA_VERSION)
    }

    fn open_read_only_with_schema_range(
        path: impl AsRef<Path>,
        minimum_schema: i64,
        maximum_schema: i64,
    ) -> Result<Self> {
        let connection = Connection::open_with_flags(
            path.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| {
            format!(
                "failed to open SQLite store read-only {}",
                path.as_ref().display()
            )
        })?;
        configure_read_only_connection(&connection)?;
        let store = Self {
            connection,
            snapshot_roots_json: None,
            prospective_identity_cache: RefCell::new(None),
        };
        let current = store.schema_version()?;
        if !(minimum_schema..=maximum_schema).contains(&current) {
            bail!(
                "store schema {current} is outside supported read-only schema range \
                 {minimum_schema}..={maximum_schema}"
            );
        }
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let connection = Connection::open_in_memory()?;
        let mut store = Self {
            connection,
            snapshot_roots_json: None,
            prospective_identity_cache: RefCell::new(None),
        };
        store.migrate()?;
        Ok(store)
    }

    /// Decide under an external writer exclusion whether exact operation-ID
    /// runtime cleanup can be proven empty without migrating a legacy store.
    /// Schema 15 predates the operation owner table, so it cannot contain a
    /// runtime staging row authorized by a durable operation ID. A forbidden
    /// pre-existing future table is deliberately not treated as empty; the
    /// writable open must authenticate and reject it.
    pub fn runtime_operation_cleanup_requires_writable_store(&self) -> Result<bool> {
        let version = self.schema_version()?;
        Ok(version >= 16 || table_exists(&self.connection, "runtime_import_operation_owners")?)
    }

    /// Decide under an external writer exclusion whether exact operation-ID
    /// scan cleanup can be proven empty without migrating a legacy store.
    /// Before schema 17, a scan whose ID equals the operation ID is retained as
    /// ambiguous evidence and must go through authenticated migration. If no
    /// such scan and no forbidden future ownership table exists, there is no
    /// operation-owned staging state to clean.
    pub fn scan_operation_cleanup_requires_writable_store(
        &self,
        operation_id: &str,
    ) -> Result<bool> {
        let version = self.schema_version()?;
        if version >= 17 || table_exists(&self.connection, "scan_operation_staging")? {
            return Ok(true);
        }
        if !table_exists(&self.connection, "scans")? {
            return Ok(false);
        }
        Ok(self
            .connection
            .query_row(
                "SELECT 1 FROM scans WHERE id=?1",
                [operation_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Decide under an external writer exclusion whether legacy scan
    /// reconciliation needs a writable migration. Completed history alone is
    /// immutable and can wait until a later authorized store mutation; active
    /// staging must be migrated so it can be adopted or cancelled. A forbidden
    /// future ownership table is deliberately sent through authenticated open.
    pub fn legacy_scan_reconciliation_requires_writable_store(&self) -> Result<bool> {
        let version = self.schema_version()?;
        if version >= 17 || table_exists(&self.connection, "scan_operation_staging")? {
            return Ok(true);
        }
        if !table_exists(&self.connection, "scans")?
            || !table_has_column(&self.connection, "scans", "status")?
        {
            return Ok(false);
        }
        self.connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM scans WHERE status='staging')",
                [],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// Run read-only store work with a SQLite progress callback.
    ///
    /// The callback is checked before the operation and periodically while
    /// SQLite traverses rows. Returning `true` interrupts the active query.
    pub fn interruptible_read<T, C, F>(&mut self, mut cancelled: C, operation: F) -> Result<T>
    where
        C: FnMut() -> bool + Send + 'static,
        F: FnOnce(&Store) -> Result<T>,
    {
        if cancelled() {
            bail!("store read cancelled before traversal");
        }
        self.connection.progress_handler(100, Some(cancelled));
        let before = read_cache::observe_before_read(&self.connection);
        let begin = self.connection.execute_batch("BEGIN DEFERRED TRANSACTION");
        let began = begin.is_ok();
        let result = match begin {
            Ok(()) => {
                let _pinned = read_cache::pin_read(&self.connection, before);
                operation(self).context("store read failed or was cancelled during traversal")
            }
            Err(error) => Err(error.into()),
        };
        self.connection.progress_handler(0, None::<fn() -> bool>);
        if !began {
            return result;
        }
        let finish = if result.is_ok() {
            self.connection.execute_batch("COMMIT")
        } else {
            self.connection.execute_batch("ROLLBACK")
        };
        match (result, finish) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error).context("failed to finish store read transaction"),
        }
    }

    pub fn schema_version(&self) -> Result<i64> {
        self.connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("failed to read schema version")
    }

    /// リクエスト専用の接続で、スナップショットの検索先を固定する。
    pub fn restrict_snapshot_reads_to_root(&mut self, canonical_root: &Path) -> Result<()> {
        if !canonical_root.is_absolute() || self.snapshot_roots_json.is_some() {
            bail!("invalid snapshot root binding");
        }
        self.snapshot_roots_json =
            Some(self.recorded_roots_json(&RootNotations::of(canonical_root)?)?);
        Ok(())
    }

    /// スキャンした root の配下にある対象のために、検索先をその root に固定する。
    /// 固定したら、その root から見た対象の相対パスを返す。対象が root と同じでも
    /// 配下でもなければ、固定せずに `None` を返す。
    pub fn try_restrict_to_enclosing_scan_root(
        &mut self,
        scan_id: &str,
        canonical_target: &Path,
    ) -> Result<Option<PathBuf>> {
        let recorded: Option<String> = self
            .connection
            .query_row("SELECT root FROM scans WHERE id=?1", [scan_id], |row| {
                row.get(0)
            })
            .optional()?;
        let Some(recorded) = recorded else {
            return Ok(None);
        };
        // 記録されたパスは開かず、対象の祖先と照合する。パスの成分で比べる
        // ため、`/repo` と `/repo-other` も区別できる。
        for ancestor in canonical_target.ancestors() {
            if Self::matches_recorded_root(ancestor, &recorded)? {
                self.restrict_snapshot_reads_to_root(ancestor)?;
                return Ok(Some(canonical_target.strip_prefix(ancestor)?.to_owned()));
            }
        }
        Ok(None)
    }

    /// 明示的に選択された専用 Store の履歴を、移動済みの root でも読める
    /// ようにする。失敗・進行中のスキャンも含め、2 種類以上なら適用しない。
    pub fn try_restrict_to_sole_scan_root(&mut self) -> Result<bool> {
        if self.snapshot_roots_json.is_some() {
            bail!("snapshot root already bound");
        }
        let mut query = self
            .connection
            .prepare("SELECT DISTINCT root FROM scans LIMIT 2")?;
        let roots = query
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if roots.len() != 1 {
            return Ok(false);
        }
        // DB の文字列をパスとして開かず、以降の SQL の照合値としてだけ使う。
        // 別の接続が新しい root を追加しても、取得対象は増えない。
        self.snapshot_roots_json = Some(serde_json::to_string(&roots)?);
        Ok(true)
    }

    /// doctor 専用の読み取り接続で、件数や直近イベントの抽出より前に
    /// キャッシュの対象を絞る。一時ビューは接続を閉じると破棄される。
    pub fn restrict_doctor_cache_reads(&mut self) -> Result<()> {
        let roots = self
            .snapshot_roots_json
            .as_ref()
            .context("missing doctor root")?;
        if !self.connection.is_readonly(rusqlite::MAIN_DB)? {
            bail!("doctor cache views require a read-only store");
        }
        let tx = self.connection.transaction()?;
        tx.execute(
            "CREATE TEMP TABLE doctor_roots AS SELECT value AS root FROM json_each(?1)",
            [roots],
        )?;
        tx.execute_batch(
            "CREATE TEMP VIEW doctor_scans AS
                SELECT id FROM main.scans WHERE root IN (SELECT root FROM temp.doctor_roots);
             CREATE TEMP VIEW doctor_snapshots AS
                SELECT id FROM main.completed_snapshots WHERE scan_id IN (SELECT id FROM temp.doctor_scans);
             CREATE TEMP VIEW cache_events AS
                SELECT e.* FROM main.cache_events e
                LEFT JOIN main.build_attempts b ON b.id=e.build_attempt_id
                WHERE COALESCE(e.scan_id, b.base_scan_id) IN (SELECT id FROM temp.doctor_scans);
             CREATE TEMP VIEW compiler_precise_cache AS
                SELECT * FROM main.compiler_precise_cache
                WHERE source_snapshot_id IN (SELECT id FROM temp.doctor_snapshots)
                  AND base_snapshot_id IN (SELECT id FROM temp.doctor_snapshots);",
        )?;
        for table in [
            "syntax_cache",
            "semantic_cache",
            "build_cache",
            "impact_query_cache",
        ] {
            tx.execute_batch(&format!(
                "CREATE TEMP VIEW {table} AS SELECT * FROM main.{table}
                  WHERE snapshot_id IN (SELECT id FROM temp.doctor_snapshots);"
            ))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Store と daemon の記録で同じ root の表記だけを受け入れる。
    pub fn matches_recorded_root(canonical_root: &Path, recorded: &str) -> Result<bool> {
        Ok(RootNotations::of(canonical_root)?.matches(recorded))
    }

    /// SQL で照合する表記の JSON 配列。短縮名が混ざる表記は、実際に記録された
    /// ものだけを文字列のまま照合して加える。
    fn recorded_roots_json(&self, notations: &RootNotations) -> Result<String> {
        let mut roots = notations.roots().map(str::to_owned).collect::<Vec<_>>();
        if notations.has_short_names() {
            let mut query = self.connection.prepare("SELECT DISTINCT root FROM scans")?;
            for recorded in query.query_map([], |row| row.get::<_, String>(0))? {
                let recorded = recorded?;
                if !roots.contains(&recorded) && notations.matches(&recorded) {
                    roots.push(recorded);
                }
            }
        }
        Ok(serde_json::to_string(&roots)?)
    }

    /// 差分の適用は Store 全体の current を基準にする。他のリポジトリ
    /// に切り替わっていたら、過去の親を再利用せず全体解析に戻す。
    pub fn current_incremental_base_for_root(&self, root: &Path) -> Result<Option<String>> {
        let roots = self.recorded_roots_json(&RootNotations::of(&root.canonicalize()?)?)?;
        let selected = self
            .connection
            .query_row(
                "SELECT c.id FROM current_completed_snapshot p
                  JOIN completed_snapshots c ON c.id=p.snapshot_id
                  JOIN scans s ON s.id=c.scan_id
                  WHERE p.singleton=1 AND s.root IN (SELECT value FROM json_each(?1))",
                [roots],
                |row| row.get(0),
            )
            .optional()
            .context("failed to resolve repository incremental base")?;
        self.scoped_snapshot_id(selected)
    }

    fn scan_in_scope(&self, scan_id: &str) -> Result<bool> {
        let Some(roots) = &self.snapshot_roots_json else {
            return Ok(true);
        };
        // 移行前の Store には最新の scan メタデータ列が存在しない。
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM scans WHERE id=?1 AND root IN (SELECT value FROM json_each(?2)))",
            params![scan_id, roots],
            |row| row.get(0),
        )?)
    }

    fn snapshot_in_scope(&self, snapshot_id: &str) -> Result<bool> {
        let Some(root) = &self.snapshot_roots_json else {
            return Ok(true);
        };
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM completed_snapshots c JOIN scans s ON s.id=c.scan_id
                            WHERE c.id=?1 AND s.root IN (SELECT value FROM json_each(?2)))",
            params![snapshot_id, root],
            |row| row.get(0),
        )?)
    }

    fn require_snapshot_in_scope(&self, snapshot_id: &str) -> Result<()> {
        if !self.snapshot_in_scope(snapshot_id)? {
            bail!("completed snapshot was not found");
        }
        Ok(())
    }

    fn scoped_snapshot_id(&self, id: Option<String>) -> Result<Option<String>> {
        if let Some(id) = &id
            && !self.snapshot_in_scope(id)?
        {
            return Ok(None);
        }
        Ok(id)
    }

    fn repository_current(&self, roots: &str) -> Result<Option<(String, String)>> {
        // 切替と並行しても current と退避先を同じ SQLite 読み取り時点で見る。
        // 旧 Store では、各試行が開始時に観測した current が scans に残る。
        // キャッシュで古いグラフに戻った場合も、完了グラフの親とは独立している。
        //
        // 旧 Store には同じ root の別表記が並ぶことがある。格納順に頼らず、
        // current、退避行、観測の順に見て、同じ種類の中では新しい行を選ぶ。
        // 退避行の新しさは、最後に成功したスキャンと、スキャンを増やさずに
        // 昇格する build / runtime のスナップショットの、遅い方の時刻で決める。
        let displaced = if table_exists(&self.connection, "displaced_repository_currents")? {
            "UNION ALL
             SELECT c.id, a.id, 1,
                    MAX(COALESCE(julianday(a.completed_at), 0),
                        COALESCE(julianday(c.created_at), 0)),
                    d.rowid
               FROM displaced_repository_currents d
               JOIN completed_snapshots c ON c.id=d.snapshot_id
               JOIN scans owner ON owner.id=c.scan_id AND owner.root=d.root
               JOIN scans a ON a.id=d.scan_id AND a.root=d.root
              WHERE d.root IN (SELECT value FROM json_each(?1))"
        } else {
            ""
        };
        self.connection
            .query_row(
                &format!(
                    "WITH candidates(snapshot_id, scan_id, source_rank, recency, row_order) AS (
                     SELECT c.id, COALESCE(success.id, owner.id), 0, 0, 0
                       FROM current_completed_snapshot p
                       JOIN completed_snapshots c ON c.id=p.snapshot_id
                       JOIN scans owner ON owner.id=c.scan_id
                       LEFT JOIN current_successful a ON a.singleton=1
                       LEFT JOIN scans success ON success.id=a.scan_id AND success.root=owner.root
                      WHERE p.singleton=1 AND owner.root IN (SELECT value FROM json_each(?1))
                     {displaced}
                     UNION ALL
                     SELECT c.id, c.scan_id, 2, julianday(observed.started_at), observed.rowid
                       FROM scans observed
                       JOIN completed_snapshots c ON c.id=observed.parent_snapshot_id
                       JOIN scans owner ON owner.id=c.scan_id
                      WHERE owner.root IN (SELECT value FROM json_each(?1))
                 )
                 SELECT snapshot_id, scan_id FROM candidates
                  ORDER BY source_rank, recency DESC, row_order DESC
                  LIMIT 1"
                ),
                [roots],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .context("failed to resolve repository current snapshot")
    }

    pub fn current_snapshot_id(&self) -> Result<Option<String>> {
        if let Some(roots) = &self.snapshot_roots_json {
            return Ok(self.repository_current(roots)?.map(|(id, _)| id));
        }
        self.connection
            .query_row(
                "SELECT snapshot_id FROM current_completed_snapshot WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("failed to load current completed snapshot")
    }

    pub fn snapshot_id_for_source(
        &self,
        source_kind: &str,
        source_attempt_id: &str,
    ) -> Result<Option<String>> {
        if !matches!(source_kind, "scan" | "build" | "runtime") {
            bail!("invalid snapshot source kind {source_kind}");
        }
        if source_kind == "scan" && !self.scan_in_scope(source_attempt_id)? {
            return Ok(None);
        }
        let selected = self
            .connection
            .query_row(
                "SELECT snapshot_id FROM snapshot_sources
                  WHERE source_kind=?1 AND source_attempt_id=?2",
                params![source_kind, source_attempt_id],
                |row| row.get(0),
            )
            .optional()
            .context("failed to resolve completed snapshot source")?;
        self.scoped_snapshot_id(selected)
    }

    pub fn snapshot_id_for_scan_selection(&self, scan_id: &str) -> Result<Option<String>> {
        if !self.scan_in_scope(scan_id)? {
            return Ok(None);
        }
        let completed = self
            .connection
            .query_row(
                "SELECT id FROM completed_snapshots
                  WHERE scan_id=?1 AND status='completed'
                  ORDER BY julianday(created_at) DESC, rowid DESC LIMIT 1",
                [scan_id],
                |row| row.get(0),
            )
            .optional()
            .context("failed to resolve completed snapshot for scan")?;
        if completed.is_some() {
            return self.scoped_snapshot_id(completed);
        }
        self.snapshot_id_for_source("scan", scan_id)
    }

    pub fn completed_snapshot(&self, snapshot_id: &str) -> Result<Option<CompletedSnapshotRecord>> {
        if !self.snapshot_in_scope(snapshot_id)? {
            return Ok(None);
        }
        let mut snapshot = load_completed_snapshot_record(&self.connection, snapshot_id)?;
        if let Some(record) = &mut snapshot {
            record.parent_snapshot_id =
                self.scoped_snapshot_id(record.parent_snapshot_id.take())?;
        }
        Ok(snapshot)
    }

    pub fn first_completed_snapshot_id_for_source_revision(
        &self,
        source_revision: &str,
    ) -> Result<Option<String>> {
        self.connection
            .query_row(
                "SELECT c.id FROM completed_snapshots c JOIN scans s ON s.id=c.scan_id
                  WHERE c.source_revision=?1 AND c.status='completed' AND (?2 IS NULL OR s.root IN (SELECT value FROM json_each(?2)))
                  ORDER BY c.id ASC
                  LIMIT 1",
                params![source_revision, self.snapshot_roots_json],
                |row| row.get(0),
            )
            .optional()
            .context("failed to resolve the first completed snapshot for a source revision")
    }

    pub fn create_snapshot_name(
        &mut self,
        name: &str,
        snapshot_id: &str,
    ) -> Result<SnapshotNameRecord> {
        validate_snapshot_name(name)?;
        let snapshot = self
            .completed_snapshot(snapshot_id)?
            .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
        if snapshot.status != "completed" {
            bail!("snapshot {snapshot_id} is not completed");
        }
        let integrity = self.verify_snapshot_integrity(snapshot_id)?;
        if !integrity.valid {
            bail!(
                "completed snapshot {snapshot_id} failed integrity validation: {}",
                integrity.reasons.join(",")
            );
        }
        let named_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        // 件数確認から挿入まで別の接続による書き込みを許さない。
        let tx = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count: usize = tx.query_row(
            "SELECT COUNT(*) FROM snapshot_names WHERE snapshot_id=?1",
            [snapshot_id],
            |row| row.get(0),
        )?;
        if count >= MAX_SNAPSHOT_NAMES {
            return Err(SnapshotNameLimitExceeded.into());
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO snapshot_names(name, snapshot_id, named_at)
             VALUES (?1, ?2, ?3)",
            params![name, snapshot_id, named_at],
        )?;
        if inserted == 0 {
            let existing = tx.query_row(
                "SELECT name, snapshot_id FROM snapshot_names WHERE name=?1 COLLATE NOCASE",
                [name],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )?;
            bail!(
                "snapshot name {:?} already exists for {}; choose another name",
                existing.0,
                existing.1
            );
        }
        tx.commit()?;
        Ok(SnapshotNameRecord {
            name: name.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            named_at,
        })
    }

    const SNAPSHOT_NAMES_SCOPE: &str = "FROM snapshot_names n
        JOIN completed_snapshots c ON c.id=n.snapshot_id
        JOIN scans s ON s.id=c.scan_id WHERE ?1 IS NULL OR s.root IN (SELECT value FROM json_each(?1))";

    pub fn snapshot_names(&self) -> Result<Vec<SnapshotNameRecord>> {
        self.snapshot_names_window(0, -1)
    }

    fn snapshot_names_window(&self, offset: i64, limit: i64) -> Result<Vec<SnapshotNameRecord>> {
        let mut statement = self.connection.prepare(&format!(
            "SELECT n.name, n.snapshot_id, n.named_at {}
              ORDER BY n.name COLLATE BINARY, n.snapshot_id COLLATE BINARY
              LIMIT ?2 OFFSET ?3",
            Self::SNAPSHOT_NAMES_SCOPE,
        ))?;
        statement
            .query_map(params![self.snapshot_roots_json, limit, offset], |row| {
                Ok(SnapshotNameRecord {
                    name: row.get(0)?,
                    snapshot_id: row.get(1)?,
                    named_at: row.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("failed to list snapshot names")
    }

    pub fn snapshot_names_page<C>(
        &mut self,
        offset: usize,
        limit: usize,
        cancelled: C,
    ) -> Result<StorePage<SnapshotNameRecord>>
    where
        C: FnMut() -> bool + Send + 'static,
    {
        if limit == 0 {
            bail!("snapshot name page limit must be positive");
        }
        let offset = i64::try_from(offset).context("snapshot name page offset is too large")?;
        let limit = i64::try_from(limit).context("snapshot name page limit is too large")?;
        self.interruptible_read(cancelled, |store| {
            let total_items = store.connection.query_row(
                &format!("SELECT COUNT(*) {}", Self::SNAPSHOT_NAMES_SCOPE),
                [&store.snapshot_roots_json],
                |row| row.get(0),
            )?;
            let items = store.snapshot_names_window(offset, limit)?;
            Ok(StorePage { items, total_items })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn find_completed_snapshot_nodes_page<C>(
        &mut self,
        snapshot_id: &str,
        query: &str,
        match_mode: NodeTextMatch,
        kinds: &[String],
        offset: usize,
        limit: usize,
        cancelled: C,
    ) -> Result<StorePage<NodeSummaryRecord>>
    where
        C: FnMut() -> bool + Send + 'static,
    {
        if limit == 0 {
            bail!("completed snapshot node page limit must be positive");
        }
        let offset = i64::try_from(offset).context("node page offset is too large")?;
        let limit = i64::try_from(limit).context("node page limit is too large")?;
        let kinds_owned = kinds.to_vec();
        self.interruptible_read(cancelled, |store| {
            store.require_snapshot_in_scope(snapshot_id)?;
            verify_completed_snapshot_seal(&store.connection, snapshot_id)?;
            match classify_completed_snapshot_layers(&store.connection, snapshot_id)? {
                CompletedSnapshotLayerShape::NotFound => {
                    bail!("completed snapshot {snapshot_id} was not found")
                }
                CompletedSnapshotLayerShape::Invalid => bail!(
                    "completed snapshot {snapshot_id} node projection failed integrity validation"
                ),
                CompletedSnapshotLayerShape::PlainScan(scan_id) => plain_scan_nodes_page(
                    &store.connection,
                    &scan_id,
                    query,
                    match_mode,
                    &kinds_owned,
                    offset,
                    limit,
                ),
                CompletedSnapshotLayerShape::Layered => {
                    let kinds_json = serde_json::to_string(&kinds_owned)?;
                    completed_snapshot_nodes_page(
                        &store.connection,
                        snapshot_id,
                        query,
                        match_mode,
                        &kinds_json,
                        offset,
                        limit,
                    )
                }
            }
        })
    }

    /// Find one node by exact id in a completed snapshot, with its properties.
    ///
    /// `find_completed_snapshot_nodes_page` projects only the public identity
    /// fields so that node pages stay cheap. A single-node read (MCP
    /// `agent_node_get`) also needs the properties, for example the `path` of
    /// a Web file node whose locator is `file://…` (Issue #601). This matches
    /// the node with the node page query, so the snapshot projection is
    /// validated exactly as for a page, and then reads the properties of that
    /// one node in the same read transaction and under the same storage seal
    /// check.
    ///
    /// Returns `None` when the snapshot does not contain the node.
    pub fn find_completed_snapshot_node<C>(
        &mut self,
        snapshot_id: &str,
        node_id: &str,
        cancelled: C,
    ) -> Result<Option<NodeRecord>>
    where
        C: FnMut() -> bool + Send + 'static,
    {
        self.interruptible_read(cancelled, |store| {
            store.require_snapshot_in_scope(snapshot_id)?;
            verify_completed_snapshot_seal(&store.connection, snapshot_id)?;
            if let Some(kept) = read_cache::peek_completed_snapshot(&store.connection, snapshot_id)
            {
                return Ok(kept
                    .nodes
                    .binary_search_by(|node| node.id.as_str().cmp(node_id))
                    .ok()
                    .map(|index| kept.nodes[index].clone()));
            }
            match classify_completed_snapshot_layers(&store.connection, snapshot_id)? {
                CompletedSnapshotLayerShape::NotFound => {
                    bail!("completed snapshot {snapshot_id} was not found")
                }
                CompletedSnapshotLayerShape::Invalid => bail!(
                    "completed snapshot {snapshot_id} node projection failed integrity validation"
                ),
                CompletedSnapshotLayerShape::PlainScan(scan_id) => {
                    let row = store
                        .connection
                        .prepare_cached(
                            "SELECT id, kind, locator, display_name, properties_json
                               FROM nodes
                              WHERE scan_id=?1 AND id=?2",
                        )?
                        .query_row(params![scan_id, node_id], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, String>(4)?,
                            ))
                        })
                        .optional()?;
                    let Some((id, kind, locator, display_name, raw_properties)) = row else {
                        return Ok(None);
                    };
                    let properties = serde_json::from_str(&raw_properties).with_context(|| {
                        format!("completed snapshot node {node_id} has invalid properties")
                    })?;
                    Ok(Some(NodeRecord {
                        id,
                        kind,
                        locator,
                        display_name,
                        properties,
                    }))
                }
                CompletedSnapshotLayerShape::Layered => {
                    let Some(node) = completed_snapshot_single_node_layered(
                        &store.connection,
                        snapshot_id,
                        node_id,
                    )?
                    else {
                        return Ok(None);
                    };
                    let properties = completed_snapshot_node_properties(
                        &store.connection,
                        snapshot_id,
                        node_id,
                    )?
                    .with_context(|| {
                        format!("completed snapshot {snapshot_id} node {node_id} has no properties")
                    })?;
                    Ok(Some(NodeRecord {
                        id: node.id,
                        kind: node.kind,
                        locator: node.locator,
                        display_name: node.display_name,
                        properties,
                    }))
                }
            }
        })
    }

    pub fn snapshot_id_for_name(&self, name: &str) -> Result<Option<String>> {
        let selected = self
            .connection
            .query_row(
                "SELECT snapshot_id FROM snapshot_names WHERE name=?1 COLLATE NOCASE",
                [name],
                |row| row.get(0),
            )
            .optional()
            .context("failed to resolve completed snapshot name")?;
        self.scoped_snapshot_id(selected)
    }

    pub fn resolve_completed_snapshot_selector(&self, selector: &str) -> Result<String> {
        if selector.trim().is_empty() {
            bail!("snapshot selector must not be empty");
        }
        if selector.eq_ignore_ascii_case("current") {
            return self
                .current_snapshot_id()?
                .context("no current completed snapshot is available");
        }
        if selector.eq_ignore_ascii_case("latest") {
            bail!(
                "snapshot selector \"latest\" is reserved; use current, a snapshot name, or a stable ID"
            );
        }
        let by_id = self
            .completed_snapshot(selector)?
            .map(|snapshot| snapshot.id);
        let by_name = self.snapshot_id_for_name(selector)?;
        match (by_id, by_name) {
            (Some(id), Some(named_id)) if id != named_id => bail!(
                "snapshot selector {selector:?} is ambiguous between stable ID {id} and named snapshot {named_id}"
            ),
            (Some(id), _) | (_, Some(id)) => Ok(id),
            (None, None) => bail!("snapshot selector {selector:?} was not found"),
        }
    }

    pub fn completed_snapshot_details(
        &self,
        snapshot_id: &str,
    ) -> Result<CompletedSnapshotDetails> {
        let snapshot = self
            .completed_snapshot(snapshot_id)?
            .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
        verify_completed_snapshot_seal(&self.connection, snapshot_id)?;
        let mut names = {
            let mut statement = self.connection.prepare(
                "SELECT name FROM snapshot_names
                  WHERE snapshot_id=?1 ORDER BY name COLLATE BINARY",
            )?;
            statement
                .query_map([snapshot_id], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        names.sort();
        // Only the current snapshot may take the one reconstruction the read
        // cache keeps. Listing other snapshots reuses it when it matches but
        // never evicts it just to read their coverage (Issue #599). When the
        // read cache is inactive or this is not the current snapshot, compute
        // coverage directly from SQL/layer metadata without loading the graph.
        let mut coverage = if let Some(kept) =
            read_cache::peek_completed_snapshot(&self.connection, snapshot_id)
        {
            kept.coverage.clone()
        } else if read_cache::is_cacheable(&self.connection)
            && self.current_snapshot_id()?.as_deref() == Some(snapshot_id)
        {
            self.load_completed_snapshot_shared(snapshot_id)?
                .coverage
                .clone()
        } else {
            load_completed_snapshot_coverage(&self.connection, snapshot_id)?
        };
        coverage.completeness.sort();
        coverage.completeness.dedup();
        coverage.reasons.sort();
        coverage.reasons.dedup();
        Ok(CompletedSnapshotDetails {
            snapshot,
            names,
            coverage,
        })
    }

    pub fn verify_snapshot_integrity(&self, snapshot_id: &str) -> Result<SnapshotIntegrityRecord> {
        self.require_snapshot_in_scope(snapshot_id)?;
        verify_snapshot_integrity_on(&self.connection, snapshot_id)
    }

    /// Explicitly removes terminal attempts that never produced a completed
    /// snapshot. Completed snapshot payloads, their source attempts, staging
    /// attempts, and the current pointer are always retained.
    pub fn garbage_collect_unreferenced_attempts(&mut self) -> Result<GarbageCollectionReport> {
        let tx = self.connection.transaction()?;
        let build_attempts_deleted = tx.execute(
            "DELETE FROM build_attempts
              WHERE status!='staging'
                AND NOT EXISTS (
                    SELECT 1 FROM snapshot_sources ss
                     WHERE ss.source_kind='build' AND ss.source_attempt_id=build_attempts.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM current_build_successful cb
                     WHERE cb.attempt_id=build_attempts.id
                )",
            [],
        )? as u64;
        let build_audits_deleted = tx.execute(
            "DELETE FROM build_audits
              WHERE NOT EXISTS (
                    SELECT 1 FROM build_attempts ba WHERE ba.audit_run_id=build_audits.run_id
              )",
            [],
        )? as u64;
        let scan_attempts_deleted = tx.execute(
            "DELETE FROM scans
              WHERE status!='staging'
                AND NOT EXISTS (
                    SELECT 1 FROM snapshot_sources ss
                     WHERE ss.source_kind='scan' AND ss.source_attempt_id=scans.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM build_attempts ba WHERE ba.base_scan_id=scans.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM current_successful cs WHERE cs.scan_id=scans.id
                )",
            [],
        )? as u64;
        tx.commit()?;
        Ok(GarbageCollectionReport {
            scan_attempts_deleted,
            build_attempts_deleted,
            build_audits_deleted,
        })
    }

    /// Finalizes staging attempts left behind when a repository daemon or one
    /// of its worker process trees exited without completing its transaction.
    /// Completed snapshot pointers are intentionally never changed.
    pub fn recover_interrupted_attempts(
        &mut self,
        root: &Path,
    ) -> Result<InterruptedAttemptRecovery> {
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let root = canonical_root.to_string_lossy().into_owned();
        let tx = self.connection.transaction()?;
        let scan_attempt_ids = {
            let mut statement = tx.prepare(
                "SELECT id FROM scans WHERE root=?1 AND status='staging' ORDER BY started_at, id",
            )?;
            statement
                .query_map([&root], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let build_attempt_ids = {
            let mut statement = tx.prepare(
                "SELECT attempt.id
                   FROM build_attempts attempt
                   JOIN scans base ON base.id=attempt.base_scan_id
                  WHERE base.root=?1 AND attempt.status='staging'
                  ORDER BY attempt.started_at, attempt.id",
            )?;
            statement
                .query_map([&root], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let completed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        for attempt_id in &build_attempt_ids {
            tx.execute(
                "UPDATE build_attempts
                    SET status='cancelled', completed_at=?2,
                        error='daemon recovered interrupted build attempt', delta_json=NULL
                  WHERE id=?1 AND status='staging'",
                params![attempt_id, completed_at],
            )?;
        }
        for scan_id in &scan_attempt_ids {
            tx.execute(
                "UPDATE incremental_deltas
                    SET status='cancelled', completed_at=?2,
                        error='daemon recovered interrupted incremental delta'
                  WHERE scan_id=?1 AND status='staging'",
                params![scan_id, completed_at],
            )?;
            tx.execute(
                "UPDATE scans
                    SET status='cancelled', completed_at=?2,
                        error='daemon recovered interrupted scan attempt'
                  WHERE id=?1 AND status='staging'",
                params![scan_id, completed_at],
            )?;
        }
        tx.commit()?;
        Ok(InterruptedAttemptRecovery {
            scan_attempt_ids,
            build_attempt_ids,
        })
    }

    pub fn start_scan(&mut self, scan_id: &str, root: &Path, strict: bool) -> Result<()> {
        self.start_scan_with_revision(scan_id, root, strict, None)
    }

    pub fn start_scan_with_revision(
        &mut self,
        scan_id: &str,
        root: &Path,
        strict: bool,
        source_revision: Option<&str>,
    ) -> Result<()> {
        self.start_scan_with_revision_and_operation(scan_id, root, strict, source_revision, None)
    }

    pub fn start_scan_for_operation(
        &mut self,
        scan_id: &str,
        root: &Path,
        strict: bool,
        source_revision: Option<&str>,
        identity: &ScanOperationStagingIdentity<'_>,
    ) -> Result<()> {
        self.start_scan_with_revision_and_operation(
            scan_id,
            root,
            strict,
            source_revision,
            Some(identity),
        )
    }

    /// Bind the health analyzer provenance to a staging scan exactly once.
    ///
    /// A repeated bind with the identical tuple is an idempotent success so a
    /// caller can safely retry after a transient boundary failure.  Any
    /// different tuple, partial tuple, or non-staging scan is rejected.  The
    /// values are persisted in the scan row and are included in completed
    /// snapshot storage seals; they are never inferred from the current
    /// repository configuration or graph protocol version.
    pub fn bind_scan_health_provenance(
        &mut self,
        scan_id: &str,
        provenance: &ScanHealthProvenance,
    ) -> Result<()> {
        validate_scan_health_provenance(provenance)?;
        let tx = self.connection.transaction()?;
        bind_scan_health_provenance_in_transaction(&tx, scan_id, provenance)?;
        tx.commit()?;
        Ok(())
    }

    fn start_scan_with_revision_and_operation(
        &mut self,
        scan_id: &str,
        root: &Path,
        strict: bool,
        source_revision: Option<&str>,
        identity: Option<&ScanOperationStagingIdentity<'_>>,
    ) -> Result<()> {
        if source_revision.is_some_and(|revision| revision.trim().is_empty()) {
            bail!("source revision must not be empty");
        }
        if let Some(identity) = identity
            && (identity.operation_id.is_empty()
                || identity.operation_id.len() > 512
                || identity.operation_id.chars().any(char::is_control)
                || identity
                    .operation_id
                    .starts_with(LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX)
                || !scan_attempt_is_bound_to_operation(scan_id, identity.operation_id, false))
        {
            bail!("operation-owned scan attempt identity is invalid");
        }
        if identity.is_some() && self.legacy_scan_operation_candidate_exists()? {
            bail!("legacy scan operation staging must be reconciled before new operation scans");
        }
        // root の所属はスキャン時に確定させる。照会時に解決し直すと、後から
        // 置かれた symlink の先に履歴が移る。存在しない root は渡された表記で残す。
        let canonical_root = root.canonicalize();
        let root = canonical_root.as_deref().unwrap_or(root);
        let parent_snapshot_id = self.current_snapshot_id()?;
        let tx = self.connection.transaction()?;
        if let Some(identity) = identity {
            replace_abandoned_scan_attempt(&tx, root, strict, identity)?;
        }
        tx.execute(
            "INSERT INTO scans(
                id, root, status, strict, started_at, protocol_version,
                parent_snapshot_id, source_revision
             ) VALUES (?1, ?2, 'staging', ?3, ?4, '1.0', ?5, ?6)",
            params![
                scan_id,
                root.to_string_lossy(),
                strict,
                Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                parent_snapshot_id,
                source_revision,
            ],
        )?;
        if let Some(identity) = identity {
            tx.execute(
                "INSERT INTO scan_operation_staging(
                     operation_id, scan_id, repository_binding_digest,
                     configuration_digest, strict, cache_enabled,
                     base_snapshot_id, validated_mutation_count,
                     prospective_snapshot_id, result_digest,
                     decision_authorization_digest, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7,
                           NULL, NULL, NULL, NULL, ?8)",
                params![
                    identity.operation_id,
                    scan_id,
                    identity.repository_binding_digest.as_slice(),
                    identity.configuration_digest.as_slice(),
                    strict,
                    identity.cache_enabled,
                    parent_snapshot_id,
                    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn ingest_event(&mut self, event: &Value) -> Result<()> {
        self.ingest_events(&[event])
    }

    pub fn ingest_events(&mut self, events: &[&Value]) -> Result<()> {
        self.ingest_event_stream(events.iter().map(|event| Ok(Cow::Borrowed(*event))))
    }

    /// Ingest events like [`Self::ingest_events`], pulling them one at a time.
    /// A caller can then keep a large worker stream in a compact form and
    /// materialize each event only while it is written (#598). An `Err` item
    /// aborts the batch and rolls back its transaction.
    pub fn ingest_event_stream<'a>(
        &mut self,
        events: impl IntoIterator<Item = Result<Cow<'a, Value>>>,
    ) -> Result<()> {
        let mut events = events.into_iter().peekable();
        let scan_id = match events.peek() {
            None => return Ok(()),
            Some(Ok(first)) => required_str(first, "scan_id")?.to_owned(),
            Some(Err(_)) => return events.next().expect("peeked event").map(|_| ()),
        };
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, &scan_id)?;
        ingest_events_in_transaction(&tx, events, &scan_id)?;
        tx.execute(
            "UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1",
            [&scan_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Ingest one worker stream and terminalize its analysis ledger row in the
    /// same SQLite transaction.  A supervisor kill can therefore leave either
    /// the whole unit prefix plus its terminal status, or neither; readers
    /// never mistake an ingested graph prefix for a completed unit.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_events_with_analysis_unit(
        &mut self,
        scan_id: &str,
        events: &[&Value],
        unit_id: &str,
        unit_root: &str,
        stage: &str,
        chunk_id: &str,
        status: &str,
        reused: bool,
        error: Option<&str>,
    ) -> Result<()> {
        self.ingest_event_stream_with_analysis_unit(
            scan_id,
            events.iter().map(|event| Ok(Cow::Borrowed(*event))),
            unit_id,
            unit_root,
            stage,
            chunk_id,
            status,
            reused,
            error,
        )
    }

    /// [`Self::ingest_events_with_analysis_unit`] for a stream pulled one
    /// event at a time, as [`Self::ingest_event_stream`] does.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_event_stream_with_analysis_unit<'a>(
        &mut self,
        scan_id: &str,
        events: impl IntoIterator<Item = Result<Cow<'a, Value>>>,
        unit_id: &str,
        unit_root: &str,
        stage: &str,
        chunk_id: &str,
        status: &str,
        reused: bool,
        error: Option<&str>,
    ) -> Result<()> {
        validate_analysis_unit_status(status)?;
        if unit_id.is_empty() || unit_root.is_empty() || stage.is_empty() {
            bail!("analysis unit ledger key must not be empty");
        }
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        ingest_events_in_transaction(&tx, events, scan_id)?;
        let mut update_ledger = tx.prepare_cached(
            "UPDATE analysis_unit_ledger
                SET status=?1, reused=?2, error=?3
              WHERE scan_id=?4 AND unit_id=?5 AND unit_root=?6
                AND stage=?7 AND chunk_id=?8",
        )?;
        let updated = update_ledger.execute(params![
            status, reused, error, scan_id, unit_id, unit_root, stage, chunk_id
        ])?;
        drop(update_ledger);
        if updated != 1 {
            bail!("analysis unit ledger update addressed an unknown unit stage/chunk");
        }
        tx.prepare_cached("UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1")?
            .execute([scan_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn save_adapter_log(
        &mut self,
        scan_id: &str,
        adapter: &str,
        stderr: &str,
        truncated: bool,
    ) -> Result<()> {
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        tx.execute(
            "INSERT INTO adapter_logs(scan_id, adapter, stderr, truncated) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(scan_id, adapter) DO UPDATE SET stderr = excluded.stderr, truncated = excluded.truncated",
            params![scan_id, adapter, stderr, truncated],
        )?;
        tx.execute(
            "UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1",
            [scan_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn validate_scan(&self, scan_id: &str) -> Result<()> {
        let validation::ScanValidationCounts {
            sites: site_count,
            resolved,
            candidates,
            external,
            unresolved,
            sites_by_profile: site_counts_by_profile,
        } = validation::validate_scan_graph(&self.connection, scan_id)?;

        let coverage_json = self
            .connection
            .query_row(
                "SELECT json FROM coverage WHERE scan_id=?1",
                [scan_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .with_context(|| format!("scan {scan_id} has no final coverage"))?;
        let coverage: CoverageRecord = serde_json::from_str(&coverage_json)?;
        let aggregate_completeness = coverage
            .completeness
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        if aggregate_completeness.len() != coverage.completeness.len() {
            bail!("scan {scan_id} coverage contains duplicate completeness levels");
        }
        let profile_count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM profiles WHERE scan_id=?1",
            [scan_id],
            |row| row.get(0),
        )?;
        let actual = [
            ("profiles", coverage.profiles, profile_count as u64),
            (
                "dependency_sites",
                coverage.dependency_sites,
                site_count as u64,
            ),
            ("resolved", coverage.resolved, resolved as u64),
            ("candidates", coverage.candidates, candidates as u64),
            ("external", coverage.external, external as u64),
            ("unresolved", coverage.unresolved, unresolved as u64),
        ];
        for (field, reported, observed) in actual {
            if reported != observed {
                bail!(
                    "scan {scan_id} coverage {field}={reported}, but the store contains {observed}"
                );
            }
        }
        let profile_coverage_count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM profile_coverage WHERE scan_id=?1",
            [scan_id],
            |row| row.get(0),
        )?;
        if profile_coverage_count != profile_count {
            bail!(
                "scan {scan_id} has {profile_count} profiles but {profile_coverage_count} profile coverage records"
            );
        }
        let mut profile_statement = self.connection.prepare(
            "SELECT profile_id, json FROM profile_coverage WHERE scan_id=?1 ORDER BY profile_id",
        )?;
        let profile_rows = profile_statement.query_map([scan_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let profiles = load_profiles(&self.connection, scan_id)?;
        let analysis_records = if self.analysis_coverage(scan_id)?.is_some() {
            Some(self.analysis_units(scan_id)?)
        } else {
            None
        };
        let expected_completeness =
            analysis_coverage::aggregate_completeness(&profiles, analysis_records.as_deref())?;
        let mut max_profile_files_discovered = 0_u64;
        let mut max_profile_files_analyzed = 0_u64;
        let mut max_profile_files_skipped = 0_u64;
        let mut max_profile_unsupported_syntax = 0_u64;
        let mut profile_executed_project_code = false;
        for row in profile_rows {
            let (profile_id, raw) = row?;
            let profile: CoverageRecord = serde_json::from_str(&raw)?;
            if profile.profiles != 1 {
                bail!(
                    "profile {profile_id} coverage must report profiles=1, found {}",
                    profile.profiles
                );
            }
            if profile.files_analyzed.checked_add(profile.files_skipped)
                != Some(profile.files_discovered)
            {
                bail!(
                    "profile {profile_id} file coverage does not satisfy discovered=analyzed+skipped"
                );
            }
            let profile_completeness = profile
                .completeness
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>();
            if profile_completeness.len() != profile.completeness.len() {
                bail!("profile {profile_id} coverage contains duplicate completeness levels");
            }
            max_profile_files_discovered =
                max_profile_files_discovered.max(profile.files_discovered);
            max_profile_files_analyzed = max_profile_files_analyzed.max(profile.files_analyzed);
            max_profile_files_skipped = max_profile_files_skipped.max(profile.files_skipped);
            max_profile_unsupported_syntax =
                max_profile_unsupported_syntax.max(profile.unsupported_syntax);
            profile_executed_project_code |= profile.project_code_executed;
            // These records were already read and validated above. Re-querying
            // the site table here scans every site once per logical profile,
            // making completion I/O grow with profiles multiplied by sites.
            let [total, resolved, candidates, external, unresolved] = site_counts_by_profile
                .get(profile_id.as_str())
                .copied()
                .unwrap_or_default();
            let reported = (
                profile.dependency_sites,
                profile.resolved,
                profile.candidates,
                profile.external,
                profile.unresolved,
            );
            let observed = (total, resolved, candidates, external, unresolved);
            if reported != observed {
                bail!(
                    "profile {profile_id} coverage site counts {reported:?} do not match stored counts {observed:?}"
                );
            }
        }
        if let Some(expected) = expected_completeness
            && aggregate_completeness != expected
        {
            bail!(
                "scan {scan_id} completeness {aggregate_completeness:?} does not equal the profile intersection {expected:?}"
            );
        }
        let profile_maximums = [
            (
                "files_discovered",
                coverage.files_discovered,
                max_profile_files_discovered,
            ),
            (
                "files_analyzed",
                coverage.files_analyzed,
                max_profile_files_analyzed,
            ),
            (
                "files_skipped",
                coverage.files_skipped,
                max_profile_files_skipped,
            ),
            (
                "unsupported_syntax",
                coverage.unsupported_syntax,
                max_profile_unsupported_syntax,
            ),
        ];
        for (field, reported, minimum) in profile_maximums {
            if reported < minimum {
                bail!(
                    "scan {scan_id} coverage {field}={reported}, below the profile maximum {minimum}"
                );
            }
        }
        if profile_executed_project_code && !coverage.project_code_executed {
            bail!("scan {scan_id} coverage hides project code execution reported by a profile");
        }
        let (files, skipped, emitted): (i64, i64, i64) = self.connection.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN skipped THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(emitted_sites), 0)
               FROM file_coverage WHERE scan_id=?1",
            [scan_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if coverage.files_discovered != files as u64
            || coverage.files_skipped != skipped as u64
            || coverage.files_analyzed != (files - skipped) as u64
        {
            bail!("scan {scan_id} file coverage does not match the per-file ledger");
        }
        if emitted as u64 > coverage.dependency_sites {
            bail!(
                "scan {scan_id} file ledger emitted {emitted} sites, more than the {} classified sites",
                coverage.dependency_sites
            );
        }
        let invalid_file_ledgers: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM file_coverage
              WHERE scan_id=?1 AND discovered_sites != emitted_sites + skipped_sites",
            [scan_id],
            |row| row.get(0),
        )?;
        if invalid_file_ledgers > 0 {
            bail!("scan {scan_id} has {invalid_file_ledgers} invalid per-file site ledgers");
        }
        Ok(())
    }

    pub fn validate_scan_for_completion(&self, scan_id: &str) -> Result<ValidatedScan> {
        let (current, mutation_count) = self
            .connection
            .query_row(
                "SELECT status, mutation_count FROM scans WHERE id=?1",
                [scan_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
            .with_context(|| format!("scan {scan_id} was not started"))?;
        if current != "staging" {
            bail!("scan {scan_id} is immutable after reaching status {current}");
        }
        self.validate_scan(scan_id)
            .with_context(|| format!("scan {scan_id} cannot be promoted before validation"))?;
        Ok(ValidatedScan {
            scan_id: scan_id.to_owned(),
            mutation_count,
        })
    }

    pub fn finish_validated_scan(
        &mut self,
        validation: ValidatedScan,
        promote: bool,
    ) -> Result<CompletedScanSnapshot> {
        let finished = self.finish_scan_inner(
            &validation.scan_id,
            "completed",
            None,
            promote,
            Some(validation.mutation_count),
            true,
        )?;
        let snapshot_id = finished
            .completed_snapshot_id
            .context("validated completed scan did not create a snapshot")?;
        Ok(CompletedScanSnapshot {
            scan_id: validation.scan_id,
            snapshot_id,
        })
    }

    pub fn load_validated_scan_summary(
        &self,
        validation: &ValidatedScan,
    ) -> Result<ValidatedScanSummary> {
        let (status, mutation_count) = self
            .connection
            .query_row(
                "SELECT status, mutation_count FROM scans WHERE id=?1",
                [&validation.scan_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
            .with_context(|| format!("scan {} was not started", validation.scan_id))?;
        if status != "staging" || mutation_count != validation.mutation_count {
            bail!(
                "scan {} changed after completion validation",
                validation.scan_id
            );
        }
        let coverage = self
            .connection
            .query_row(
                "SELECT json FROM coverage WHERE scan_id=?1",
                [&validation.scan_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .with_context(|| format!("scan {} has no final coverage", validation.scan_id))
            .and_then(|raw| serde_json::from_str(&raw).map_err(Into::into))?;
        Ok(ValidatedScanSummary {
            coverage,
            diagnostics: load_diagnostics(&self.connection, &validation.scan_id)?,
        })
    }

    /// Load the metadata needed to report a terminal non-promoted scan.
    ///
    /// This projection intentionally avoids [`Store::load_snapshot`].  A
    /// failed or cancelled attempt retains a graph for explicit partial
    /// queries, but reporting its status only needs coverage and diagnostics.
    /// The status guard keeps this API
    /// from being used for a completed or still-staging scan, whose snapshot
    /// and mutation semantics are different.
    pub fn load_terminal_scan_metadata(&self, scan_id: &str) -> Result<TerminalScanMetadata> {
        let (status, error) = self
            .connection
            .query_row(
                "SELECT status, error FROM scans WHERE id=?1",
                [scan_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?
            .with_context(|| format!("scan {scan_id} was not started"))?;
        if !matches!(
            status.as_str(),
            "partial" | "failed" | "cancelled" | "policy_failed" | "security_failed"
        ) {
            bail!("terminal scan metadata requires a non-promoted terminal scan, found {status}");
        }
        Ok(TerminalScanMetadata {
            status,
            error,
            coverage: read::load_staging_coverage(&self.connection, scan_id)?,
            diagnostics: load_diagnostics(&self.connection, scan_id)?,
            cache_events: self.cache_events_for_scan(scan_id)?,
        })
    }

    /// Seal the mutation and prospective snapshot identities of an
    /// operation-owned staging scan after complete graph validation.
    pub fn seal_scan_operation_staging(
        &mut self,
        operation_id: &str,
        validation: &ValidatedScan,
        prospective_snapshot_id: &str,
    ) -> Result<()> {
        if prospective_snapshot_id.is_empty()
            || !scan_attempt_is_bound_to_operation(&validation.scan_id, operation_id, true)
        {
            bail!("operation-owned scan staging seal is invalid");
        }
        let tx = self.connection.transaction()?;
        let data_version_before: i64 = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        let changes_before = tx.total_changes();
        let updated = tx.execute(
            "UPDATE scan_operation_staging
                SET validated_mutation_count=?1, prospective_snapshot_id=?2
              WHERE operation_id=?3 AND scan_id=?4
                AND validated_mutation_count IS NULL
                AND prospective_snapshot_id IS NULL
                AND result_digest IS NULL
                AND EXISTS (
                    SELECT 1 FROM scans
                     WHERE id=scan_operation_staging.scan_id
                       AND status='staging' AND mutation_count=?1
                       AND parent_snapshot_id IS base_snapshot_id
                )",
            params![
                validation.mutation_count,
                prospective_snapshot_id,
                operation_id,
                validation.scan_id,
            ],
        )?;
        if updated != 1 {
            bail!("operation-owned scan staging seal does not match durable staging");
        }
        let changes_after = tx.total_changes();
        tx.commit()?;
        // Updating scan_operation_staging alone does not touch any graph or scan
        // identity table. Keep a matching prospective identity cache entry valid
        // only when no other connection or trigger modified the store.
        if changes_before.checked_add(1) == Some(changes_after)
            && let Some(cached) = self.prospective_identity_cache.borrow_mut().as_mut()
            && cached.scan_id == validation.scan_id
            && cached.mutation_count == validation.mutation_count
            && cached.data_version == data_version_before
            && cached.expected_total_changes == changes_before
        {
            cached.expected_total_changes = changes_after;
        }
        Ok(())
    }

    /// Bind the complete canonical journal result to a previously sealed scan
    /// before its completion intent can be committed.
    pub fn bind_scan_operation_result(
        &mut self,
        operation_id: &str,
        result_digest: &[u8; 32],
    ) -> Result<()> {
        let binding = self.load_scan_operation_recovery_binding(operation_id)?;
        validate_internal_scan_operation_binding(&binding)?;
        let validated_mutation_count = binding
            .validated_mutation_count
            .context("operation-owned scan result has no sealed mutation count")?;
        let prospective_snapshot_id = binding
            .prospective_snapshot_id
            .as_deref()
            .context("operation-owned scan result has no sealed snapshot")?;
        if binding.operation_id != operation_id
            || binding.status != "staging"
            || validated_mutation_count != binding.mutation_count
        {
            bail!("operation-owned scan result does not match sealed staging");
        }
        let decision_authorization_digest = scan_decision_authorization_digest_from_parts(
            operation_id,
            &binding.scan_id,
            &binding.root,
            &binding.repository_binding_digest,
            &binding.configuration_digest,
            binding.strict,
            binding.cache_enabled,
            binding.base_snapshot_id.as_deref(),
            validated_mutation_count,
            prospective_snapshot_id,
            result_digest,
        );
        let tx = self.connection.transaction()?;
        let data_version_before: i64 = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        let changes_before = tx.total_changes();
        let updated = tx.execute(
            "UPDATE scan_operation_staging
                SET result_digest=?1, decision_authorization_digest=?2
              WHERE operation_id=?3
                AND validated_mutation_count IS NOT NULL
                AND prospective_snapshot_id IS NOT NULL
                AND (result_digest IS NULL OR result_digest=?1)
                AND (decision_authorization_digest IS NULL
                     OR decision_authorization_digest=?2)
                AND EXISTS (
                    SELECT 1 FROM scans
                     WHERE id=scan_operation_staging.scan_id
                       AND status='staging'
                       AND mutation_count=validated_mutation_count
                       AND parent_snapshot_id IS base_snapshot_id
                )",
            params![
                result_digest.as_slice(),
                decision_authorization_digest.as_slice(),
                operation_id,
            ],
        )?;
        if updated != 1 {
            bail!("operation-owned scan result does not match sealed staging");
        }
        let changes_after = tx.total_changes();
        tx.commit()?;
        if changes_before.checked_add(1) == Some(changes_after)
            && let Some(cached) = self.prospective_identity_cache.borrow_mut().as_mut()
            && cached.scan_id == binding.scan_id
            && cached.mutation_count == validated_mutation_count
            && cached.data_version == data_version_before
            && cached.expected_total_changes == changes_before
        {
            cached.expected_total_changes = changes_after;
        }
        Ok(())
    }

    fn load_scan_operation_recovery_binding(
        &self,
        operation_id: &str,
    ) -> Result<ScanOperationRecoveryBinding> {
        load_scan_operation_recovery_binding_from(&self.connection, operation_id)
    }

    /// Recover and promote only after every operation, request, repository,
    /// staging, snapshot, and complete-result binding has matched.
    pub fn recover_scan_completion_for_operation(
        &mut self,
        identity: &ScanCompletionRecoveryIdentity<'_>,
    ) -> Result<()> {
        if !self.scan_operation_owner_exists(identity.operation_id)? {
            self.adopt_legacy_scan_completion_for_operation(identity)?;
        }
        let binding = self.load_scan_operation_recovery_binding(identity.operation_id)?;
        validate_scan_operation_recovery_binding(&binding, identity)?;
        match binding.status.as_str() {
            "staging" => {
                let validation = self.validate_scan_for_completion(identity.scan_id)?;
                if Some(validation.mutation_count) != binding.validated_mutation_count {
                    bail!("scan staging changed after its operation result was bound");
                }
                let prospective = self.prospective_scan_snapshot_id(identity.scan_id)?;
                if prospective != identity.snapshot_id
                    || binding.prospective_snapshot_id.as_deref() != Some(prospective.as_str())
                {
                    bail!("scan staging prospective snapshot does not match recovery");
                }
                let finished = self.finish_scan_inner(
                    &validation.scan_id,
                    "completed",
                    None,
                    true,
                    Some(validation.mutation_count),
                    true,
                )?;
                if finished.completed_snapshot_id.as_deref() != Some(identity.snapshot_id) {
                    bail!("recovered scan created an unexpected completed snapshot");
                }
                if !finished.promoted
                    && self.current_snapshot_id()?.as_deref() == binding.base_snapshot_id.as_deref()
                {
                    bail!("recovered scan promotion did not update current snapshot");
                }
            }
            "completed" => {
                let snapshot_id = self
                    .snapshot_id_for_source("scan", identity.scan_id)?
                    .context("completed operation-owned scan has no snapshot source")?;
                if snapshot_id != identity.snapshot_id {
                    bail!("completed scan snapshot does not match recovery");
                }
            }
            _ => bail!("operation-owned scan is not recoverably promotable"),
        }
        // A completed scan may have been superseded before or after its
        // promotion. The expected-parent CAS above leaves that newer current
        // snapshot unchanged while still finishing the intended scan.
        Ok(())
    }

    fn scan_operation_owner_exists(&self, operation_id: &str) -> Result<bool> {
        self.connection
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM scan_operation_staging WHERE operation_id=?1
                 )",
                [operation_id],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    fn legacy_scan_operation_candidate_exists(&self) -> Result<bool> {
        self.connection
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM scan_operation_staging
                      WHERE substr(operation_id, 1, length(?1))=?1
                 )",
                [LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// Convert one migration sentinel into strict operation ownership only
    /// after complete immutable journal evidence has selected the exact scan.
    fn adopt_legacy_scan_completion_for_operation(
        &mut self,
        identity: &ScanCompletionRecoveryIdentity<'_>,
    ) -> Result<()> {
        let candidate_id = legacy_scan_operation_candidate_id(identity.scan_id);
        let candidate = self.load_scan_operation_recovery_binding(&candidate_id)?;
        validate_legacy_scan_operation_candidate(&candidate)?;
        if candidate.scan_id != identity.scan_id {
            bail!("legacy scan candidate identity does not match recovery");
        }
        let (validated_mutation_count, prospective_snapshot_id) = match candidate.status.as_str() {
            "staging" => {
                let validation = self.validate_scan_for_completion(identity.scan_id)?;
                let prospective = self.prospective_scan_snapshot_id(identity.scan_id)?;
                (validation.mutation_count, prospective)
            }
            "completed" => (
                candidate
                    .validated_mutation_count
                    .context("completed legacy scan candidate has no sealed mutation count")?,
                candidate
                    .prospective_snapshot_id
                    .clone()
                    .context("completed legacy scan candidate has no immutable snapshot")?,
            ),
            _ => bail!("legacy scan candidate is not recoverably promotable"),
        };
        if prospective_snapshot_id != identity.snapshot_id {
            bail!("legacy scan candidate snapshot does not match durable recovery");
        }
        let zero_configuration_digest = [0_u8; 32];
        let authorization_digest = scan_decision_authorization_digest_from_parts(
            identity.operation_id,
            identity.scan_id,
            &identity.repository_root.to_string_lossy(),
            identity.repository_binding_digest,
            &zero_configuration_digest,
            identity.strict,
            identity.cache_enabled,
            candidate.base_snapshot_id.as_deref(),
            validated_mutation_count,
            &prospective_snapshot_id,
            identity.result_digest,
        );
        let tx = self.connection.transaction()?;
        let updated = tx.execute(
            "UPDATE scan_operation_staging
                SET operation_id=?1, repository_binding_digest=?2,
                    configuration_digest=?3, cache_enabled=?4,
                    validated_mutation_count=?5, prospective_snapshot_id=?6,
                    result_digest=?7, decision_authorization_digest=?8
              WHERE operation_id=?9 AND scan_id=?10
                AND repository_binding_digest=zeroblob(32)
                AND configuration_digest=zeroblob(32)
                AND decision_authorization_digest=zeroblob(32)",
            params![
                identity.operation_id,
                identity.repository_binding_digest.as_slice(),
                zero_configuration_digest.as_slice(),
                identity.cache_enabled,
                validated_mutation_count,
                prospective_snapshot_id,
                identity.result_digest.as_slice(),
                authorization_digest.as_slice(),
                candidate_id,
                identity.scan_id,
            ],
        )?;
        if updated != 1 {
            bail!("legacy scan candidate changed before durable adoption");
        }
        tx.commit()?;
        let adopted = self.load_scan_operation_recovery_binding(identity.operation_id)?;
        validate_scan_operation_recovery_binding(&adopted, identity)
    }

    /// Cancel one bounded page of migration sentinels that no validated
    /// completion decision adopted. Completed historical candidates only lose
    /// their sentinel; immutable snapshots are never deleted or republished.
    pub fn reconcile_legacy_scan_operation_candidates(&mut self) -> Result<bool> {
        let tx = self.connection.transaction()?;
        let candidate_ids = {
            let mut statement = tx.prepare(
                "SELECT operation_id FROM scan_operation_staging
                  WHERE substr(operation_id, 1, length(?1))=?1
                  ORDER BY operation_id COLLATE BINARY
                  LIMIT ?2",
            )?;
            statement
                .query_map(
                    params![
                        LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX,
                        (MAX_PENDING_CANCELLED_SCAN_OPERATIONS + 1) as i64,
                    ],
                    |row| row.get::<_, String>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let more_work = candidate_ids.len() > MAX_PENDING_CANCELLED_SCAN_OPERATIONS;
        for candidate_id in candidate_ids
            .iter()
            .take(MAX_PENDING_CANCELLED_SCAN_OPERATIONS)
        {
            let candidate = load_scan_operation_recovery_binding_from(&tx, candidate_id)?;
            validate_legacy_scan_operation_candidate(&candidate)?;
            if candidate.status == "staging" {
                let completed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
                tx.execute(
                    "UPDATE incremental_deltas
                        SET status='cancelled', completed_at=?2,
                            error='unclaimed legacy operation scan staging reconciled'
                      WHERE scan_id=?1 AND status='staging'",
                    params![candidate.scan_id, completed_at],
                )?;
                let updated = tx.execute(
                    "UPDATE scans
                        SET status='cancelled', completed_at=?2,
                            error='unclaimed legacy operation scan staging reconciled'
                      WHERE id=?1 AND status='staging'",
                    params![candidate.scan_id, completed_at],
                )?;
                if updated != 1 {
                    bail!("legacy scan candidate changed before cancellation");
                }
            }
            let deleted = tx.execute(
                "DELETE FROM scan_operation_staging
                  WHERE operation_id=?1 AND scan_id=?2
                    AND decision_authorization_digest=zeroblob(32)",
                params![candidate_id, candidate.scan_id],
            )?;
            if deleted != 1 {
                bail!("legacy scan candidate changed before reconciliation");
            }
        }
        tx.commit()?;
        Ok(more_work)
    }

    /// Cancel only a scan selected by its durable operation ownership record.
    /// Absence is safe only when no scan with that operation identity exists.
    pub fn cancel_scan_for_operation(&mut self, operation_id: &str) -> Result<()> {
        let scan_id = self
            .connection
            .query_row(
                "SELECT scan_id FROM scan_operation_staging WHERE operation_id=?1",
                [operation_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(scan_id) = scan_id else {
            if self.scan(operation_id)?.is_some() {
                bail!("scan has no durable operation-owned staging binding");
            }
            return Ok(());
        };
        let binding = self.load_scan_operation_recovery_binding(operation_id)?;
        validate_internal_scan_operation_binding(&binding)?;
        if binding.scan_id != scan_id {
            bail!("scan staging operation identity changed during cancellation");
        }
        match binding.status.as_str() {
            "staging" => self.finish_scan(
                &scan_id,
                "cancelled",
                Some("operation cancelled before scan promotion"),
                false,
            ),
            "cancelled" => Ok(()),
            _ => bail!("operation-owned scan is already terminal"),
        }
    }

    /// Return one fixed-size page of cancellation ownership proofs awaiting a
    /// terminal journal acknowledgement. Each row remains until explicitly
    /// finalized after the journal transition commits.
    pub fn pending_cancelled_scan_operations(&self) -> Result<PendingCancelledScanOperations> {
        self.pending_cancelled_scan_operations_after(None)
    }

    pub fn pending_cancelled_scan_operations_after(
        &self,
        after_operation_id: Option<&str>,
    ) -> Result<PendingCancelledScanOperations> {
        let mut statement = self.connection.prepare(
            "SELECT substr(CAST(owner.operation_id AS BLOB), 1, 513)
               FROM scan_operation_staging AS owner
                    INDEXED BY scan_operation_staging_pending_cancelled
               JOIN scans AS scan ON scan.id=owner.scan_id
              WHERE scan.status='cancelled'
                AND (?1 IS NULL OR owner.operation_id COLLATE BINARY > ?1)
              ORDER BY owner.operation_id COLLATE BINARY
              LIMIT ?2",
        )?;
        let limit = i64::try_from(MAX_PENDING_CANCELLED_SCAN_OPERATIONS + 1)
            .context("cancelled scan reconciliation batch limit overflowed")?;
        let mut rows = statement.query(params![after_operation_id, limit])?;
        let mut operation_ids = Vec::with_capacity(MAX_PENDING_CANCELLED_SCAN_OPERATIONS);
        let mut more_work = false;
        while let Some(row) = rows.next()? {
            let bounded = row.get::<_, Vec<u8>>(0)?;
            if bounded.len() > 512 {
                bail!("cancelled scan operation ID exceeds its storage bound");
            }
            let operation_id = String::from_utf8(bounded)
                .context("cancelled scan operation ID is not valid UTF-8")?;
            if operation_ids.len() == MAX_PENDING_CANCELLED_SCAN_OPERATIONS {
                more_work = true;
                break;
            }
            operation_ids.push(operation_id);
        }
        let next_after_operation_id = more_work.then(|| {
            operation_ids
                .last()
                .expect("a full reconciliation page has a final operation ID")
                .clone()
        });
        Ok(PendingCancelledScanOperations {
            operation_ids,
            more_work,
            next_after_operation_id,
        })
    }

    /// Acknowledge a terminal journal cancellation/failure and remove only its
    /// already-cancelled scan ownership proof. Replays after removal are safe
    /// no-ops; active or forged bindings fail closed.
    pub fn finalize_cancelled_scan_for_operation(&mut self, operation_id: &str) -> Result<bool> {
        let exists: bool = self.connection.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM scan_operation_staging WHERE operation_id=?1
             )",
            [operation_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(false);
        }
        let binding = self.load_scan_operation_recovery_binding(operation_id)?;
        validate_internal_scan_operation_binding(&binding)?;
        if binding.status != "cancelled" {
            bail!("scan cancellation cannot be finalized before store cancellation");
        }
        let tx = self.connection.transaction()?;
        let deleted = tx.execute(
            "DELETE FROM scan_operation_staging
              WHERE operation_id=?1 AND scan_id=?2
                AND EXISTS (
                    SELECT 1 FROM scans
                     WHERE id=?2 AND status='cancelled'
                )",
            params![operation_id, binding.scan_id],
        )?;
        if deleted != 1 {
            bail!("scan cancellation ownership changed before acknowledgement");
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn finish_scan(
        &mut self,
        scan_id: &str,
        status: &str,
        error: Option<&str>,
        promote: bool,
    ) -> Result<()> {
        if !matches!(
            status,
            "completed" | "partial" | "failed" | "cancelled" | "policy_failed" | "security_failed"
        ) {
            bail!("invalid terminal scan status {status}");
        }
        if promote && status != "completed" {
            bail!("only completed scans can become the current successful scan");
        }
        let validated_mutation_count = if status == "completed" {
            Some(self.validate_scan_for_completion(scan_id)?.mutation_count)
        } else {
            None
        };
        self.finish_scan_inner(
            scan_id,
            status,
            error,
            promote,
            validated_mutation_count,
            false,
        )
        .map(|_| ())
    }

    fn finish_scan_inner(
        &mut self,
        scan_id: &str,
        status: &str,
        error: Option<&str>,
        promote: bool,
        validated_mutation_count: Option<i64>,
        allow_store_identity_cache: bool,
    ) -> Result<FinishedScan> {
        let store_cached_identity = self.prospective_identity_cache.borrow_mut().take();
        let tx = self.connection.transaction()?;
        let data_version_in_tx: i64 = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        let changes_before_tx = tx.total_changes();
        ensure_scan_staging(&tx, scan_id)?;
        if status == "completed" {
            let non_applied_delta_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM incremental_deltas
                  WHERE scan_id=?1 AND status!='applied'",
                [scan_id],
                |row| row.get(0),
            )?;
            if non_applied_delta_count != 0 {
                bail!(
                    "scan {scan_id} has {non_applied_delta_count} incremental deltas that were not applied successfully"
                );
            }
        } else {
            let delta_status = if status == "cancelled" {
                "cancelled"
            } else {
                "failed"
            };
            tx.execute(
                "UPDATE incremental_deltas
                    SET status=?2, completed_at=?3,
                        error='scan terminated before incremental delta promotion'
                  WHERE scan_id=?1 AND status='staging'",
                params![
                    scan_id,
                    delta_status,
                    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
                ],
            )?;
        }
        let observed_mutation_count =
            if let Some(validated_mutation_count) = validated_mutation_count {
                let observed: i64 = tx.query_row(
                    "SELECT mutation_count FROM scans WHERE id=?1",
                    [scan_id],
                    |row| row.get(0),
                )?;
                if observed != validated_mutation_count {
                    bail!("scan {scan_id} changed concurrently after validation; retry promotion");
                }
                Some(observed)
            } else {
                None
            };
        if promote {
            let project_code_executed: bool = tx.query_row(
                "SELECT project_code_executed FROM scans WHERE id=?1",
                [scan_id],
                |row| row.get(0),
            )?;
            if project_code_executed {
                bail!("a scan that executed project code cannot be promoted in safe mode");
            }
        }
        let completed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let changes_before_scan_update = tx.total_changes();
        tx.execute(
            "UPDATE scans SET status = ?2, completed_at = ?3, error = ?4 WHERE id = ?1",
            params![scan_id, status, completed_at, error],
        )?;
        let scan_update_clean =
            changes_before_scan_update.checked_add(1) == Some(tx.total_changes());
        let (completed_snapshot_id, promoted) = if status == "completed" {
            let (parent_snapshot_id, source_revision): (Option<String>, Option<String>) = tx
                .query_row(
                    "SELECT parent_snapshot_id, source_revision FROM scans WHERE id=?1",
                    [scan_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
            let cached_identity = if scan_update_clean && allow_store_identity_cache {
                store_cached_identity.and_then(|cached| {
                    (cached.scan_id == scan_id
                        && Some(cached.mutation_count) == observed_mutation_count
                        && cached.parent_snapshot_id == parent_snapshot_id
                        && cached.source_revision == source_revision
                        && cached.data_version == data_version_in_tx
                        && cached.expected_total_changes == changes_before_tx)
                        .then_some((cached.snapshot_id, cached.profile_ids))
                })
            } else {
                None
            };
            let (snapshot_id, promoted) = create_and_maybe_promote_scan_snapshot(
                &tx,
                SnapshotSource {
                    source_kind: "scan",
                    source_attempt_id: scan_id,
                    scan_id,
                    build_attempt_id: None,
                    runtime_import_id: None,
                    runtime_session_ids: &[],
                    parent_snapshot_id: parent_snapshot_id.as_deref(),
                    source_revision: source_revision.as_deref(),
                    created_at: &completed_at,
                },
                promote,
                cached_identity,
            )?;
            (Some(snapshot_id), promoted)
        } else {
            (None, false)
        };
        if promoted {
            tx.execute(
                "INSERT INTO current_successful(singleton, scan_id) VALUES (1, ?1)
                 ON CONFLICT(singleton) DO UPDATE SET scan_id = excluded.scan_id",
                [scan_id],
            )?;
        }
        if !matches!(status, "completed" | "cancelled") {
            tx.execute(
                "DELETE FROM scan_operation_staging WHERE scan_id=?1",
                [scan_id],
            )?;
        }
        tx.commit()?;
        Ok(FinishedScan {
            completed_snapshot_id,
            promoted,
        })
    }

    pub fn latest_attempt_id(&self) -> Result<Option<String>> {
        self.connection
            .query_row(
                "SELECT id FROM scans WHERE ?1 IS NULL OR root IN (SELECT value FROM json_each(?1))
                 ORDER BY started_at DESC, rowid DESC LIMIT 1",
                [&self.snapshot_roots_json],
                |row| row.get(0),
            )
            .optional()
            .context("failed to load latest scan")
    }

    pub fn latest_successful_id(&self) -> Result<Option<String>> {
        if let Some(roots) = &self.snapshot_roots_json {
            return Ok(self.repository_current(roots)?.map(|(_, scan)| scan));
        }
        self.connection
            .query_row(
                "SELECT scan_id FROM current_successful WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("failed to load current successful scan")
    }

    pub fn scan(&self, scan_id: &str) -> Result<Option<ScanRecord>> {
        self.connection
            .query_row(
                "SELECT id, root, status, strict, started_at, completed_at,
                        project_code_executed, error, parent_snapshot_id, source_revision,
                        health_policy_config_digest, health_analyzer_version,
                        health_finding_contract_version
                 FROM scans WHERE id = ?1 AND (?2 IS NULL OR root IN (SELECT value FROM json_each(?2)))",
                params![scan_id, self.snapshot_roots_json],
                |row| {
                    Ok(ScanRecord {
                        id: row.get(0)?,
                        root: row.get(1)?,
                        status: row.get(2)?,
                        strict: row.get(3)?,
                        started_at: row.get(4)?,
                        completed_at: row.get(5)?,
                        project_code_executed: row.get(6)?,
                        error: row.get(7)?,
                        parent_snapshot_id: row.get(8)?,
                        source_revision: row.get(9)?,
                        health_policy_config_digest: row.get(10)?,
                        health_analyzer_version: row.get(11)?,
                        health_finding_contract_version: row.get(12)?,
                    })
                },
            )
            .optional()
            .context("failed to load scan")
    }

    /// Load the bounded metadata projection used by the default doctor view.
    ///
    /// This path deliberately never reads diagnostic `raw_json`, evidence,
    /// graph edges, or adapter stderr payloads.
    pub fn scan_attempt_summary(&self, scan_id: &str) -> Result<ScanAttemptSummaryRecord> {
        if !self.scan_in_scope(scan_id)? {
            bail!("scan was not found");
        }
        let Some(snapshot_id) = self.alias_snapshot_id(scan_id)? else {
            return load_scan_attempt_summary(&self.connection, scan_id);
        };
        // 所有元のスキャンには、別名が指さない build / runtime 層や親も連なる。
        // 詳細表示と同じ層だけを数えるため、一時表で main の表を隠して読む。
        // ロールバックすると一時表も消える。
        let tx = self.connection.unchecked_transaction()?;
        let snapshot = load_completed_snapshot_record(&tx, &snapshot_id)?
            .context("cached scan snapshot was not found")?;
        let (base, overlay_scan_ids) = cache::resolve_semantic_noop_base(&tx, snapshot)?;
        // 親は要約に使わない。壊れた自己参照を再帰 CTE がたどらないよう外す。
        tx.execute(
            "CREATE TEMP TABLE completed_snapshots AS
             SELECT id, scan_id, NULL AS parent_snapshot_id, build_attempt_id,
                    runtime_session_set_json, status, created_at
               FROM main.completed_snapshots WHERE id=?1",
            [&base.id],
        )?;
        // semantic no-op は集計対象のうちログだけを差し替え、残りは親から継ぐ。
        tx.execute(
            "CREATE TEMP TABLE adapter_logs AS
             SELECT scan_id, adapter, stderr, truncated FROM main.adapter_logs WHERE scan_id=?1",
            [&base.scan_id],
        )?;
        for overlay_scan_id in overlay_scan_ids.iter().rev() {
            tx.execute(
                "DELETE FROM temp.adapter_logs WHERE adapter IN (
                     SELECT adapter FROM main.adapter_logs WHERE scan_id=?1
                 )",
                [overlay_scan_id],
            )?;
            tx.execute(
                "INSERT INTO temp.adapter_logs(scan_id, adapter, stderr, truncated)
                 SELECT ?2, adapter, stderr, truncated
                   FROM main.adapter_logs WHERE scan_id=?1",
                params![overlay_scan_id, base.scan_id],
            )?;
        }
        let mut summary = load_scan_attempt_summary(&tx, &base.scan_id)?;
        tx.rollback()?;
        let project_code_executed = summary.scan.project_code_executed;
        summary.scan = self.scan(scan_id)?.context("scan was not found")?;
        summary.scan.project_code_executed = project_code_executed;
        Ok(summary)
    }

    /// キャッシュヒットの試行はグラフの行を持たず、同じ root が所有する
    /// スナップショットの別名になる。別名でなければ `None` を返す。
    fn alias_snapshot_id(&self, scan_id: &str) -> Result<Option<String>> {
        self.connection
            .query_row(
                "SELECT snapshot.id
                   FROM scans alias
                   JOIN snapshot_sources source
                     ON source.source_kind='scan' AND source.source_attempt_id=alias.id
                   JOIN completed_snapshots snapshot ON snapshot.id=source.snapshot_id
                   JOIN scans owner ON owner.id=snapshot.scan_id AND owner.root=alias.root
                  WHERE alias.id=?1 AND owner.id<>alias.id
                    AND NOT EXISTS (SELECT 1 FROM coverage WHERE scan_id=alias.id)",
                [scan_id],
                |row| row.get(0),
            )
            .optional()
            .context("failed to resolve the snapshot of a cached scan")
    }

    pub fn load_snapshot(&self, scan_id: &str) -> Result<GraphSnapshot> {
        if self.completed_snapshot(scan_id)?.is_some() {
            return self.load_completed_snapshot(scan_id);
        }
        let scan = self.scan(scan_id)?.context("scan was not found")?;
        if scan.status == "completed"
            && let Some(snapshot_id) = self.snapshot_id_for_scan_selection(scan_id)?
        {
            return self.load_completed_snapshot(&snapshot_id);
        }
        let mut snapshot = self.load_base_snapshot(scan_id)?;
        let Some(attempt_id) = self.current_build_attempt_id(scan_id)? else {
            return Ok(snapshot);
        };
        let raw = self
            .connection
            .query_row(
                "SELECT delta_json FROM build_attempts
                  WHERE id=?1 AND base_scan_id=?2 AND status='completed'",
                params![attempt_id, scan_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten()
            .with_context(|| {
                format!("promoted build attempt {attempt_id} has no completed delta")
            })?;
        let delta: BuildGraphDelta = serde_json::from_str(&raw)?;
        merge_build_delta(&mut snapshot, delta, &attempt_id)?;
        Ok(snapshot)
    }

    /// Compute the content-addressed identity a validated scan graph would
    /// receive if it were promoted, without creating a completed snapshot or
    /// changing the current pointer.
    pub fn prospective_scan_snapshot_id(&self, scan_id: &str) -> Result<String> {
        let (status, mutation_count, parent_snapshot_id, source_revision): (
            String,
            i64,
            Option<String>,
            Option<String>,
        ) = self
            .connection
            .prepare_cached(
                "SELECT status, mutation_count, parent_snapshot_id, source_revision
                   FROM scans WHERE id=?1",
            )?
            .query_row([scan_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()?
            .with_context(|| format!("scan {scan_id} was not found"))?;
        let can_cache = status == "staging" && self.connection.is_autocommit();
        let (data_version_before, changes_before) = if can_cache {
            let dv: i64 = self
                .connection
                .query_row("PRAGMA data_version", [], |row| row.get(0))?;
            (dv, self.connection.total_changes())
        } else {
            (0, 0)
        };
        if can_cache
            && let Some(cached) = self.prospective_identity_cache.borrow().as_ref()
            && cached.scan_id == scan_id
            && cached.mutation_count == mutation_count
            && cached.parent_snapshot_id == parent_snapshot_id
            && cached.source_revision == source_revision
            && cached.data_version == data_version_before
            && cached.expected_total_changes == changes_before
        {
            return Ok(cached.snapshot_id.clone());
        }
        let (snapshot_id, profile_ids) = completed_snapshot_identity(
            &self.connection,
            scan_id,
            None,
            &[],
            parent_snapshot_id.as_deref(),
            source_revision.as_deref(),
        )?;
        if can_cache {
            let data_version_after: i64 =
                self.connection
                    .query_row("PRAGMA data_version", [], |row| row.get(0))?;
            let changes_after = self.connection.total_changes();
            if data_version_after == data_version_before && changes_after == changes_before {
                *self.prospective_identity_cache.borrow_mut() = Some(CachedProspectiveIdentity {
                    scan_id: scan_id.to_owned(),
                    mutation_count,
                    parent_snapshot_id,
                    source_revision,
                    data_version: data_version_after,
                    expected_total_changes: changes_after,
                    snapshot_id: snapshot_id.clone(),
                    profile_ids,
                });
            }
        }
        Ok(snapshot_id)
    }

    /// Loads a completed snapshot.
    ///
    /// When the process has called [`enable_read_cache`] and this is a
    /// read-only handle, the result is copied from the reconstruction kept by
    /// [`Self::load_completed_snapshot_shared`], which is several times faster
    /// than reconstructing it from SQLite on a large store.
    pub fn load_completed_snapshot(&self, snapshot_id: &str) -> Result<GraphSnapshot> {
        self.load_completed_snapshot_shared(snapshot_id)
            .map(Arc::unwrap_or_clone)
    }

    /// Loads a completed snapshot as a shared value.
    ///
    /// The result equals the one reconstructed from SQLite. When the process
    /// has called [`enable_read_cache`] and this is a read-only handle, the
    /// reconstructed snapshot is reused by later read-only handles on the same
    /// store until any of the store files change (Issue #599).
    pub fn load_completed_snapshot_shared(&self, snapshot_id: &str) -> Result<Arc<GraphSnapshot>> {
        self.require_snapshot_in_scope(snapshot_id)?;
        read_cache::load_completed_snapshot_with(&self.connection, snapshot_id, || {
            load_completed_snapshot_from_connection(&self.connection, snapshot_id)
        })
    }

    /// Load only node identities/kinds and edge endpoints for graph-topology
    /// queries such as cycle detection.
    ///
    /// Plain scan snapshots can be projected directly from normalized tables
    /// without parsing node properties, edge conditions, sites, or evidence.
    /// Layered snapshots retain the full reconstruction path so build/runtime
    /// overlays and semantic no-op inheritance preserve their exact semantics.
    pub fn load_completed_topology(&self, snapshot_id: &str) -> Result<GraphTopology> {
        self.require_snapshot_in_scope(snapshot_id)?;
        let record = load_completed_snapshot_record(&self.connection, snapshot_id)?
            .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
        let semantic_noop = record.build_attempt_id.is_none()
            && record.runtime_session_ids.is_empty()
            && incremental::scan_is_semantic_noop_overlay(&self.connection, &record.scan_id)?;
        let layered = record.source_kind != "scan"
            || record.build_attempt_id.is_some()
            || !record.runtime_session_ids.is_empty()
            || semantic_noop;
        if !layered {
            return load_scan_topology(&self.connection, &record.scan_id);
        }
        Ok(topology_from_snapshot(
            load_completed_snapshot_from_connection(&self.connection, snapshot_id)?,
        ))
    }

    /// Loads only the effective profile records for a completed snapshot.
    ///
    /// Semantic no-op snapshots inherit profiles unchanged from their parent,
    /// so this metadata projection avoids reconstructing the repository graph.
    pub fn load_completed_snapshot_profiles(
        &self,
        snapshot_id: &str,
    ) -> Result<Vec<ProfileRecord>> {
        self.require_snapshot_in_scope(snapshot_id)?;
        load_completed_snapshot_profiles_from_connection(&self.connection, snapshot_id)
    }

    /// Load the original profile declaration for a staging scan.
    ///
    /// Profile coverage is stored separately, so this returns only the
    /// declaration payload. Core uses it when several source-batch workers
    /// converge on one logical profile and must merge the bounded observation
    /// fields before accepting the next upsert.
    pub fn load_scan_profile_declaration(
        &self,
        scan_id: &str,
        profile_id: &str,
    ) -> Result<Option<Value>> {
        if !self.scan_in_scope(scan_id)? {
            return Ok(None);
        }
        let raw = self
            .connection
            .query_row(
                "SELECT json FROM profiles WHERE scan_id=?1 AND id=?2",
                params![scan_id, profile_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(Into::into))
            .transpose()
    }

    /// Load a single staging node for a strict canonical membership join.
    pub fn load_scan_node_payload(&self, scan_id: &str, node_id: &str) -> Result<Option<Value>> {
        if !self.scan_in_scope(scan_id)? {
            return Ok(None);
        }
        let raw = self
            .connection
            .query_row(
                "SELECT raw_json FROM nodes WHERE scan_id=?1 AND id=?2",
                params![scan_id, node_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(Into::into))
            .transpose()
    }

    fn load_base_snapshot(&self, scan_id: &str) -> Result<GraphSnapshot> {
        load_base_snapshot_from_connection(&self.connection, scan_id)
    }

    pub fn resolve_scan_id(&self, requested: Option<&str>, latest_attempt: bool) -> Result<String> {
        if let Some(id) = requested {
            if self.scan(id)?.is_none() {
                bail!("scan {id} was not found");
            }
            return Ok(id.to_owned());
        }
        let id = if latest_attempt {
            self.latest_attempt_id()?
        } else {
            self.latest_successful_id()?
        };
        id.context("no matching scan is available")
    }

    /// Create the immutable expected-unit set for a staging scan.
    ///
    /// Unit rows are written before workers start.  A later read can therefore
    /// distinguish a worker that was never scheduled from one that completed
    /// and can derive partial coverage after cancellation or process restart.
    pub fn initialize_analysis_unit_ledger(
        &mut self,
        scan_id: &str,
        contract_version: &str,
        plan_id: Option<&str>,
        input_digest: Option<&str>,
        records: &[AnalysisUnitLedgerRecord],
    ) -> Result<()> {
        if contract_version.trim().is_empty() {
            bail!("analysis unit contract version must not be empty");
        }
        if plan_id.is_some_and(|value| value.is_empty())
            || input_digest.is_some_and(|value| value.is_empty())
        {
            bail!("analysis unit plan and input identities must not be empty");
        }
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        let metadata = tx
            .query_row(
                "SELECT contract_version, plan_id, input_digest
                   FROM analysis_scan_metadata WHERE scan_id=?1",
                [scan_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?;
        if let Some((observed_contract, observed_plan, observed_input)) = metadata {
            if observed_contract != contract_version
                || observed_plan.as_deref() != plan_id
                || observed_input.as_deref() != input_digest
            {
                bail!("analysis unit ledger metadata changed after initialization");
            }
        } else {
            tx.execute(
                "INSERT INTO analysis_scan_metadata(
                     scan_id, contract_version, plan_id, input_digest, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    scan_id,
                    contract_version,
                    plan_id,
                    input_digest,
                    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                ],
            )?;
        }
        let existing_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM analysis_unit_ledger WHERE scan_id=?1",
            [scan_id],
            |row| row.get(0),
        )?;
        if existing_count != 0 {
            bail!("analysis unit ledger was already initialized");
        }
        let mut keys = BTreeSet::new();
        for record in records {
            validate_analysis_unit_ledger_record(record, scan_id)?;
            let key = (
                record.unit_id.as_str(),
                record.unit_root.as_str(),
                record.stage.as_str(),
                record.chunk_id.as_str(),
            );
            if !keys.insert(key) {
                bail!("analysis unit ledger contains duplicate unit stage/chunk");
            }
            insert_analysis_unit_ledger_record(&tx, scan_id, record)?;
        }
        tx.execute(
            "UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1",
            [scan_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Replace the ledger rows of execution units a re-split superseded with
    /// the rows of their replacements, before any replacement runs.
    ///
    /// A superseded row must exist and must not have completed: the scheduler
    /// only re-splits units whose worker failed, so no ingested result is ever
    /// removed from the attempt.  Replacement rows must be new to the attempt.
    /// Retained rows are untouched; the plan and input identities of the
    /// attempt do not change because a re-split keeps the discovery plan.
    pub fn resplit_analysis_unit_ledger(
        &mut self,
        scan_id: &str,
        superseded: &[AnalysisUnitLedgerRecord],
        replacements: &[AnalysisUnitLedgerRecord],
    ) -> Result<()> {
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        for record in superseded {
            validate_analysis_unit_ledger_record(record, scan_id)?;
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM analysis_unit_ledger
                      WHERE scan_id=?1 AND unit_id=?2 AND unit_root=?3
                        AND stage=?4 AND chunk_id=?5",
                    params![
                        scan_id,
                        record.unit_id,
                        record.unit_root,
                        record.stage,
                        record.chunk_id
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            match status.as_deref() {
                None => bail!("analysis unit re-split superseded an unknown unit stage/chunk"),
                Some("completed") => {
                    bail!("analysis unit re-split cannot supersede a completed unit stage/chunk")
                }
                Some(_) => {}
            }
            tx.execute(
                "DELETE FROM analysis_unit_ledger
                  WHERE scan_id=?1 AND unit_id=?2 AND unit_root=?3
                    AND stage=?4 AND chunk_id=?5",
                params![
                    scan_id,
                    record.unit_id,
                    record.unit_root,
                    record.stage,
                    record.chunk_id
                ],
            )?;
        }
        for record in replacements {
            validate_analysis_unit_ledger_record(record, scan_id)?;
            let present: i64 = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM analysis_unit_ledger
                     WHERE scan_id=?1 AND unit_id=?2 AND unit_root=?3
                       AND stage=?4 AND chunk_id=?5
                )",
                params![
                    scan_id,
                    record.unit_id,
                    record.unit_root,
                    record.stage,
                    record.chunk_id
                ],
                |row| row.get(0),
            )?;
            if present != 0 {
                bail!("analysis unit re-split replacement duplicates a unit stage/chunk");
            }
            insert_analysis_unit_ledger_record(&tx, scan_id, record)?;
        }
        tx.execute(
            "UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1",
            [scan_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Apply terminal execution status to the expected unit rows.
    pub fn finalize_analysis_unit_ledger(
        &mut self,
        scan_id: &str,
        records: &[AnalysisUnitLedgerRecord],
    ) -> Result<AnalysisCoverageSummary> {
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        for record in records {
            validate_analysis_unit_ledger_record(record, scan_id)?;
            let updated = tx.execute(
                "UPDATE analysis_unit_ledger
                    SET status=?1, reused=?2, error=?3
                  WHERE scan_id=?4 AND unit_id=?5 AND unit_root=?6
                    AND stage=?7 AND chunk_id=?8",
                params![
                    record.status,
                    record.reused,
                    record.error,
                    scan_id,
                    record.unit_id,
                    record.unit_root,
                    record.stage,
                    record.chunk_id,
                ],
            )?;
            if updated != 1 {
                bail!("analysis unit ledger update addressed an unknown unit stage/chunk");
            }
        }
        tx.execute(
            "UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1",
            [scan_id],
        )?;
        tx.commit()?;
        self.analysis_coverage(scan_id)?
            .context("analysis unit ledger has no metadata")
    }

    /// Read deterministic unit evidence for an analysis attempt.
    /// A proven semantic no-op inherits its parent's evidence, retaining the
    /// original execution scan IDs and fingerprints rather than claiming that
    /// the overlay executed workers or produced new checkpoint inputs.
    pub fn analysis_units(&self, scan_id: &str) -> Result<Vec<AnalysisUnitLedgerRecord>> {
        let evidence_scan = incremental::analysis_evidence_scan(&self.connection, scan_id)?;
        let scan_id = evidence_scan.as_str();
        let mut statement = self.connection.prepare(
            "SELECT scan_id, contract_version, unit_id, adapter, unit_root, stage,
                    chunk_id, chunk_index, chunk_count, status, reused,
                    source_paths_json, context_paths_json, auxiliary_paths_json,
                    context_fingerprint, input_fingerprint, dependency_ids_json,
                    unknown_dependencies, error
               FROM analysis_unit_ledger
              WHERE scan_id=?1
              ORDER BY unit_id COLLATE BINARY, unit_root COLLATE BINARY,
                       stage COLLATE BINARY, chunk_index, chunk_id COLLATE BINARY",
        )?;
        let rows = statement.query_map([scan_id], |row| {
            let source_paths: String = row.get(11)?;
            let context_paths: String = row.get(12)?;
            let auxiliary_paths: String = row.get(13)?;
            let dependency_ids: String = row.get(16)?;
            Ok(AnalysisUnitLedgerRecord {
                scan_id: row.get(0)?,
                contract_version: row.get(1)?,
                unit_id: row.get(2)?,
                adapter: row.get(3)?,
                unit_root: row.get(4)?,
                stage: row.get(5)?,
                chunk_id: row.get(6)?,
                chunk_index: row.get::<_, Option<i64>>(7)?.map(|value| value as u64),
                chunk_count: row.get::<_, Option<i64>>(8)?.map(|value| value as u64),
                status: row.get(9)?,
                reused: row.get(10)?,
                source_paths: serde_json::from_str(&source_paths).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        11,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                context_paths: serde_json::from_str(&context_paths).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        12,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                auxiliary_paths: serde_json::from_str(&auxiliary_paths).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        13,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                context_fingerprint: row.get(14)?,
                input_fingerprint: row.get(15)?,
                dependency_ids: serde_json::from_str(&dependency_ids).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        16,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                unknown_dependencies: row.get(17)?,
                error: row.get(18)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Return whether a worker identity was declared in the attempt ledger.
    ///
    /// Callers that do not initialize an analysis ledger still use the legacy
    /// ingestion path.  The scheduler initializes every row before dispatch,
    /// so this predicate lets the worker-output path select atomic ingestion
    /// only when the corresponding unit is part of the current attempt.
    pub fn analysis_unit_ledger_contains(
        &self,
        scan_id: &str,
        unit_id: &str,
        unit_root: &str,
        stage: &str,
        chunk_id: &str,
    ) -> Result<bool> {
        let present = self.connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM analysis_unit_ledger
                 WHERE scan_id=?1 AND unit_id=?2 AND unit_root=?3
                   AND stage=?4 AND chunk_id=?5
            )",
            params![scan_id, unit_id, unit_root, stage, chunk_id],
            |row| row.get::<_, i64>(0),
        )?;
        Ok(present != 0)
    }

    /// Return the immutable scan-level analysis completeness projection.
    /// For a semantic no-op this describes the inherited execution evidence;
    /// its input digest remains the original analysis input identity.
    pub fn analysis_coverage(&self, scan_id: &str) -> Result<Option<AnalysisCoverageSummary>> {
        let evidence_scan = incremental::analysis_evidence_scan(&self.connection, scan_id)?;
        let scan_id = evidence_scan.as_str();
        let metadata = self
            .connection
            .query_row(
                "SELECT contract_version, plan_id, input_digest
                   FROM analysis_scan_metadata WHERE scan_id=?1",
                [scan_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((contract, plan_id, input_digest)) = metadata else {
            return Ok(None);
        };
        let records = self.analysis_units(scan_id)?;
        let mut summary = analysis_coverage::aggregate_analysis_coverage(
            &contract,
            plan_id.as_deref(),
            input_digest.as_deref(),
            &records,
        );
        // Unit execution and semantic precision are separate facts. A worker
        // can terminalize successfully while reporting only syntax coverage,
        // so derive the latter from the persisted profile completion rows and
        // the durable unit ledger instead of counting terminal rows alone.
        let profiles = load_profiles(&self.connection, scan_id)?;
        summary.semantic_complete_units =
            analysis_coverage::semantic_complete_units(&profiles, Some(&records));
        Ok(Some(summary))
    }

    pub fn has_final_coverage(&self, scan_id: &str) -> Result<bool> {
        Ok(self
            .connection
            .query_row("SELECT 1 FROM coverage WHERE scan_id=?1", [scan_id], |_| {
                Ok(())
            })
            .optional()?
            .is_some())
    }

    pub fn mark_coverage_incomplete(&mut self, scan_id: &str, reason: &str) -> Result<()> {
        self.mark_coverage_limit(scan_id, reason, false)
    }

    /// Preserve execution and syntax coverage while recording that unresolved
    /// dependency context prevents a repository-wide semantic guarantee.
    pub fn mark_semantic_coverage_incomplete(&mut self, scan_id: &str, reason: &str) -> Result<()> {
        self.mark_coverage_limit(scan_id, reason, true)
    }

    fn mark_coverage_limit(
        &mut self,
        scan_id: &str,
        reason: &str,
        semantic_only: bool,
    ) -> Result<()> {
        let tx = self.connection.transaction()?;
        ensure_scan_staging(&tx, scan_id)?;
        let mut coverage = read::load_staging_coverage(&tx, scan_id)?;
        if semantic_only {
            coverage
                .completeness
                .retain(|level| level != "semantic-complete");
        } else {
            coverage.completeness.clear();
        }
        coverage.reasons.push(reason.to_owned());
        coverage.reasons.sort();
        coverage.reasons.dedup();
        tx.execute(
            "INSERT INTO coverage(scan_id, json) VALUES (?1, ?2)
             ON CONFLICT(scan_id) DO UPDATE SET json=excluded.json",
            params![scan_id, serde_json::to_string(&coverage)?],
        )?;
        tx.execute(
            "UPDATE scans SET mutation_count=mutation_count+1 WHERE id=?1",
            [scan_id],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn insert_analysis_unit_ledger_record(
    tx: &Transaction<'_>,
    scan_id: &str,
    record: &AnalysisUnitLedgerRecord,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO analysis_unit_ledger(
             scan_id, contract_version, unit_id, adapter, unit_root, stage,
             chunk_id, chunk_index, chunk_count, status, reused,
             source_paths_json, context_paths_json, auxiliary_paths_json,
             context_fingerprint, input_fingerprint, dependency_ids_json,
             unknown_dependencies, error
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                   ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
    )?
    .execute(params![
        scan_id,
        record.contract_version,
        record.unit_id,
        record.adapter,
        record.unit_root,
        record.stage,
        record.chunk_id,
        record.chunk_index.map(|value| value as i64),
        record.chunk_count.map(|value| value as i64),
        record.status,
        record.reused,
        serde_json::to_string(&record.source_paths)?,
        serde_json::to_string(&record.context_paths)?,
        serde_json::to_string(&record.auxiliary_paths)?,
        record.context_fingerprint,
        record.input_fingerprint,
        serde_json::to_string(&record.dependency_ids)?,
        record.unknown_dependencies,
        record.error,
    ])?;
    Ok(())
}

fn validate_analysis_unit_ledger_record(
    record: &AnalysisUnitLedgerRecord,
    scan_id: &str,
) -> Result<()> {
    if record.scan_id != scan_id {
        bail!("analysis unit ledger record belongs to another scan");
    }
    for (name, value, max) in [
        ("contract version", record.contract_version.as_str(), 4096),
        ("unit ID", record.unit_id.as_str(), 4096),
        ("adapter", record.adapter.as_str(), 128),
        ("unit root", record.unit_root.as_str(), 4096),
        ("stage", record.stage.as_str(), 128),
    ] {
        if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
            bail!("analysis unit ledger {name} is invalid");
        }
    }
    if record.chunk_id.len() > 4096 || record.chunk_id.chars().any(char::is_control) {
        bail!("analysis unit ledger chunk ID is invalid");
    }
    if !matches!(
        record.status.as_str(),
        "queued" | "running" | "completed" | "failed" | "cancelled" | "unanalysed" | "unknown"
    ) {
        bail!("analysis unit ledger status is invalid");
    }
    if record.stage == "typed"
        && (record.contract_version != "depgraph-analysis-unit-v2" || record.adapter != "go")
    {
        bail!("typed analysis unit ledger rows require Go analysis-unit v2");
    }
    match (record.chunk_index, record.chunk_count) {
        (None, None) => {}
        (Some(index), Some(count)) if count > 0 && index < count => {}
        _ => bail!("analysis unit ledger chunk metadata is invalid"),
    }
    for path in record
        .source_paths
        .iter()
        .chain(record.context_paths.iter())
        .chain(record.auxiliary_paths.iter())
    {
        if path.len() > 4096 || path.chars().any(char::is_control) {
            bail!("analysis unit ledger path is invalid");
        }
    }
    if record
        .dependency_ids
        .iter()
        .any(|dependency| dependency.len() > 4096 || dependency.chars().any(char::is_control))
    {
        bail!("analysis unit ledger dependency ID is invalid");
    }
    if record
        .context_fingerprint
        .as_ref()
        .is_some_and(|value| value.len() > 4096 || value.chars().any(char::is_control))
        || record
            .input_fingerprint
            .as_ref()
            .is_some_and(|value| value.len() > 4096 || value.chars().any(char::is_control))
        || record
            .error
            .as_ref()
            .is_some_and(|value| value.len() > 16 * 1024 || value.chars().any(char::is_control))
    {
        bail!("analysis unit ledger metadata is invalid");
    }
    Ok(())
}

fn load_scan_operation_recovery_binding_from(
    connection: &Connection,
    operation_id: &str,
) -> Result<ScanOperationRecoveryBinding> {
    connection
        .query_row(
            "SELECT owner.operation_id, owner.scan_id,
                    owner.repository_binding_digest, owner.configuration_digest,
                    owner.strict, owner.cache_enabled, owner.base_snapshot_id,
                    owner.validated_mutation_count, owner.prospective_snapshot_id,
                    owner.result_digest, owner.decision_authorization_digest,
                    scan.root, scan.status, scan.strict, scan.parent_snapshot_id,
                    scan.mutation_count
               FROM scan_operation_staging AS owner
               JOIN scans AS scan ON scan.id=owner.scan_id
              WHERE owner.operation_id=?1",
            [operation_id],
            |row| {
                Ok(ScanOperationRecoveryBinding {
                    operation_id: row.get(0)?,
                    scan_id: row.get(1)?,
                    repository_binding_digest: row.get(2)?,
                    configuration_digest: row.get(3)?,
                    strict: row.get(4)?,
                    cache_enabled: row.get(5)?,
                    base_snapshot_id: row.get(6)?,
                    validated_mutation_count: row.get(7)?,
                    prospective_snapshot_id: row.get(8)?,
                    result_digest: row.get(9)?,
                    decision_authorization_digest: row.get(10)?,
                    root: row.get(11)?,
                    status: row.get(12)?,
                    scan_strict: row.get(13)?,
                    parent_snapshot_id: row.get(14)?,
                    mutation_count: row.get(15)?,
                })
            },
        )
        .optional()?
        .context("scan completion has no durable operation-owned staging binding")
}

fn legacy_runtime_import_owner_id(import_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"depgraph-legacy-runtime-import-owner-v1");
    digest.update((import_id.len() as u64).to_be_bytes());
    digest.update(import_id.as_bytes());
    let digest = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("{LEGACY_RUNTIME_IMPORT_OWNER_PREFIX}{digest}")
}

fn legacy_scan_operation_candidate_id(scan_id: &str) -> String {
    format!(
        "{LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX}{:x}",
        Sha256::digest(scan_id.as_bytes())
    )
}

fn append_scan_authorization_digest_part(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

#[allow(clippy::too_many_arguments)]
fn scan_decision_authorization_digest_from_parts(
    operation_id: &str,
    scan_id: &str,
    repository_root: &str,
    repository_binding_digest: &[u8],
    configuration_digest: &[u8],
    strict: bool,
    cache_enabled: bool,
    base_snapshot_id: Option<&str>,
    validated_mutation_count: i64,
    prospective_snapshot_id: &str,
    result_digest: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"depgraph:scan-operation-completion-decision:v1\0");
    for value in [
        operation_id.as_bytes(),
        scan_id.as_bytes(),
        repository_root.as_bytes(),
        repository_binding_digest,
        configuration_digest,
        &[u8::from(strict)],
        &[u8::from(cache_enabled)],
        base_snapshot_id.unwrap_or_default().as_bytes(),
        &validated_mutation_count.to_be_bytes(),
        prospective_snapshot_id.as_bytes(),
        result_digest,
    ] {
        append_scan_authorization_digest_part(&mut hasher, value);
    }
    hasher.finalize().into()
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("snapshot name must not be empty");
    }
    if name.len() > 64 {
        bail!("snapshot name must be at most 64 ASCII characters");
    }
    if !name.is_ascii() {
        bail!("snapshot name must contain only ASCII characters");
    }
    if name.eq_ignore_ascii_case("current") || name.eq_ignore_ascii_case("latest") {
        bail!("snapshot name {name:?} is reserved");
    }
    if name
        .get(.."snapshot:".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("snapshot:"))
    {
        bail!("snapshot name must not use the stable ID prefix \"snapshot:\"");
    }
    let mut bytes = name.bytes();
    let first = bytes.next().expect("empty snapshot names were rejected");
    if !first.is_ascii_alphanumeric()
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!(
            "snapshot name must start with an ASCII letter or digit and contain only letters, digits, '.', '_', or '-'"
        );
    }
    Ok(())
}

fn ingest_event_in_transaction(
    tx: &Transaction<'_>,
    event: &Value,
    next_diagnostic_ordinal: &mut Option<i64>,
) -> Result<()> {
    let scan_id = required_str(event, "scan_id")?;
    let event_type = required_str(event, "event")?;
    let adapter = event
        .get("adapter")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match event_type {
        "scan_started" => {
            if let Some(executed) = event.get("project_code_executed").and_then(Value::as_bool) {
                tx.prepare_cached(
                    "UPDATE scans SET project_code_executed = project_code_executed OR ?2 WHERE id = ?1",
                )?
                .execute(params![scan_id, executed])?;
            }
        }
        "profile_declared" => insert_profile(tx, scan_id, required_object(event, "profile")?)?,
        "node_upsert" => insert_node(tx, scan_id, required_object(event, "node")?)?,
        "dependency_site" => insert_site(tx, scan_id, required_object(event, "site")?)?,
        "edge_upsert" => insert_edge(tx, scan_id, required_object(event, "edge")?)?,
        "diagnostic" => insert_diagnostic(
            tx,
            scan_id,
            adapter,
            required_object(event, "diagnostic")?,
            next_diagnostic_ordinal,
        )?,
        "file_completed" => insert_file_coverage(tx, scan_id, adapter, event)?,
        "profile_completed" => insert_profile_coverage(tx, scan_id, event)?,
        "scan_completed" => {
            let coverage = required_object(event, "coverage")?;
            let existing = tx
                .query_row(
                    "SELECT json FROM coverage WHERE scan_id = ?1",
                    [scan_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .map(|raw| serde_json::from_str::<Value>(&raw))
                .transpose()?;
            let (coverage_json, project_code_executed) = match existing {
                Some(current) => {
                    let merged = merge_coverage(current, coverage.clone());
                    let executed = merged
                        .get("project_code_executed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    (serde_json::to_string(&merged)?, executed)
                }
                None => {
                    let executed = coverage
                        .get("project_code_executed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    (serde_json::to_string(coverage)?, executed)
                }
            };
            tx.prepare_cached(
                "INSERT INTO coverage(scan_id, json) VALUES (?1, ?2)
                 ON CONFLICT(scan_id) DO UPDATE SET json = excluded.json",
            )?
            .execute(params![scan_id, coverage_json])?;
            if project_code_executed {
                tx.prepare_cached("UPDATE scans SET project_code_executed = 1 WHERE id = ?1")?
                    .execute([scan_id])?;
            }
        }
        other => bail!("unknown protocol event {other}"),
    }
    Ok(())
}

fn ingest_events_in_transaction<'a>(
    tx: &Transaction<'_>,
    events: impl IntoIterator<Item = Result<Cow<'a, Value>>>,
    scan_id: &str,
) -> Result<()> {
    let mut next_diagnostic_ordinal = None;
    for event in events {
        let event = event?;
        if required_str(&event, "scan_id")? != scan_id {
            bail!("event batch contains multiple scan IDs");
        }
        ingest_event_in_transaction(tx, &event, &mut next_diagnostic_ordinal)?;
    }
    Ok(())
}

fn validate_analysis_unit_status(status: &str) -> Result<()> {
    if matches!(
        status,
        "queued" | "running" | "completed" | "failed" | "cancelled" | "unanalysed" | "unknown"
    ) {
        Ok(())
    } else {
        bail!("analysis unit ledger status is invalid: {status}")
    }
}

fn ensure_scan_staging(tx: &Transaction<'_>, scan_id: &str) -> Result<()> {
    let status = tx
        .query_row("SELECT status FROM scans WHERE id=?1", [scan_id], |row| {
            row.get::<_, String>(0)
        })
        .optional()?
        .with_context(|| format!("scan {scan_id} was not started"))?;
    if status != "staging" {
        bail!("scan {scan_id} is immutable after reaching status {status}");
    }
    Ok(())
}

fn replace_abandoned_scan_attempt(
    tx: &Transaction<'_>,
    root: &Path,
    strict: bool,
    identity: &ScanOperationStagingIdentity<'_>,
) -> Result<()> {
    let existing = tx
        .query_row(
            "SELECT owner.scan_id, owner.repository_binding_digest,
                    owner.configuration_digest, owner.strict, owner.cache_enabled,
                    owner.base_snapshot_id, scan.root, scan.status, scan.strict,
                    scan.parent_snapshot_id
               FROM scan_operation_staging AS owner
               JOIN scans AS scan ON scan.id=owner.scan_id
              WHERE owner.operation_id=?1",
            [identity.operation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, bool>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, bool>(8)?,
                    row.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .optional()?;
    let Some((
        scan_id,
        repository_binding_digest,
        configuration_digest,
        owner_strict,
        cache_enabled,
        base_snapshot_id,
        stored_root,
        status,
        scan_strict,
        parent_snapshot_id,
    )) = existing
    else {
        return Ok(());
    };
    if !scan_attempt_is_bound_to_operation(&scan_id, identity.operation_id, true)
        || repository_binding_digest.as_slice() != identity.repository_binding_digest.as_slice()
        || configuration_digest.as_slice() != identity.configuration_digest.as_slice()
        || owner_strict != strict
        || scan_strict != strict
        || cache_enabled != identity.cache_enabled
        || stored_root != root.to_string_lossy()
        || base_snapshot_id != parent_snapshot_id
    {
        bail!("abandoned scan attempt does not match its durable operation owner");
    }
    let completed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    match status.as_str() {
        "staging" => {
            tx.execute(
                "UPDATE incremental_deltas
                    SET status='cancelled', completed_at=?2,
                        error='operation reclaimed abandoned scan attempt'
                  WHERE scan_id=?1 AND status='staging'",
                params![scan_id, completed_at],
            )?;
            let updated = tx.execute(
                "UPDATE scans
                    SET status='cancelled', completed_at=?2,
                        error='operation reclaimed abandoned scan attempt'
                  WHERE id=?1 AND status='staging'",
                params![scan_id, completed_at],
            )?;
            if updated != 1 {
                bail!("abandoned scan attempt changed before replacement");
            }
        }
        "cancelled" => {}
        _ => bail!("operation-owned scan attempt is not replaceable"),
    }
    let deleted = tx.execute(
        "DELETE FROM scan_operation_staging
          WHERE operation_id=?1 AND scan_id=?2",
        params![identity.operation_id, scan_id],
    )?;
    if deleted != 1 {
        bail!("abandoned scan attempt ownership changed before replacement");
    }
    Ok(())
}

fn scan_attempt_is_bound_to_operation(
    scan_id: &str,
    operation_id: &str,
    allow_legacy_identity: bool,
) -> bool {
    if allow_legacy_identity && scan_id == operation_id {
        return true;
    }
    let owner_digest = Sha256::digest(operation_id.as_bytes());
    let prefix = format!("scan-attempt:{owner_digest:x}:");
    scan_id.strip_prefix(&prefix).is_some_and(|nonce| {
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn validate_internal_scan_operation_binding(binding: &ScanOperationRecoveryBinding) -> Result<()> {
    let unsealed_native_identity = binding.decision_authorization_digest.is_none()
        && scan_attempt_is_bound_to_operation(&binding.scan_id, &binding.operation_id, true);
    let authorized_decision = binding
        .decision_authorization_digest
        .as_deref()
        .filter(|digest| *digest != [0_u8; 32])
        .and_then(|digest| {
            Some((
                digest,
                binding.validated_mutation_count?,
                binding.prospective_snapshot_id.as_deref()?,
                binding.result_digest.as_deref()?,
            ))
        })
        .is_some_and(
            |(digest, mutation_count, prospective_snapshot_id, result_digest)| {
                digest
                    == scan_decision_authorization_digest_from_parts(
                        &binding.operation_id,
                        &binding.scan_id,
                        &binding.root,
                        &binding.repository_binding_digest,
                        &binding.configuration_digest,
                        binding.strict,
                        binding.cache_enabled,
                        binding.base_snapshot_id.as_deref(),
                        mutation_count,
                        prospective_snapshot_id,
                        result_digest,
                    )
                    .as_slice()
            },
        );
    if (!unsealed_native_identity && !authorized_decision)
        || binding
            .operation_id
            .starts_with(LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX)
        || binding.repository_binding_digest.len() != 32
        || binding.configuration_digest.len() != 32
        || binding.strict != binding.scan_strict
        || binding.base_snapshot_id != binding.parent_snapshot_id
    {
        bail!("scan staging operation ownership is inconsistent");
    }
    Ok(())
}

fn validate_legacy_scan_operation_candidate(binding: &ScanOperationRecoveryBinding) -> Result<()> {
    let zero_digest = [0_u8; 32];
    let exact_identity =
        binding.operation_id == legacy_scan_operation_candidate_id(&binding.scan_id);
    let exact_authority = binding.repository_binding_digest.as_slice() == zero_digest
        && binding.configuration_digest.as_slice() == zero_digest
        && binding.decision_authorization_digest.as_deref() == Some(zero_digest.as_slice())
        && !binding.cache_enabled;
    let exact_scan = binding.strict == binding.scan_strict
        && binding.base_snapshot_id == binding.parent_snapshot_id;
    let exact_state = match binding.status.as_str() {
        "staging" => {
            binding.validated_mutation_count.is_none()
                && binding.prospective_snapshot_id.is_none()
                && binding.result_digest.is_none()
        }
        "completed" => {
            binding.validated_mutation_count == Some(binding.mutation_count)
                && binding.prospective_snapshot_id.is_some()
                && binding.result_digest.is_none()
        }
        _ => false,
    };
    if !exact_identity || !exact_authority || !exact_scan || !exact_state {
        bail!("legacy scan operation candidate is inconsistent");
    }
    Ok(())
}

fn validate_scan_operation_recovery_binding(
    binding: &ScanOperationRecoveryBinding,
    identity: &ScanCompletionRecoveryIdentity<'_>,
) -> Result<()> {
    validate_internal_scan_operation_binding(binding)?;
    let repository_root = identity.repository_root.to_string_lossy();
    if binding.operation_id != identity.operation_id
        || binding.scan_id != identity.scan_id
        || binding.repository_binding_digest.as_slice()
            != identity.repository_binding_digest.as_slice()
        || binding
            .decision_authorization_digest
            .as_deref()
            .is_none_or(|digest| digest == [0_u8; 32])
        || binding.strict != identity.strict
        || binding.scan_strict != identity.strict
        || binding.cache_enabled != identity.cache_enabled
        || binding.base_snapshot_id != binding.parent_snapshot_id
        || binding.validated_mutation_count != Some(binding.mutation_count)
        || binding.prospective_snapshot_id.as_deref() != Some(identity.snapshot_id)
        || binding.result_digest.as_deref() != Some(identity.result_digest.as_slice())
        || binding.root != repository_root
    {
        bail!("scan completion recovery does not match durable operation staging");
    }
    Ok(())
}

pub(crate) fn bind_scan_health_provenance_in_transaction(
    tx: &Transaction<'_>,
    scan_id: &str,
    provenance: &ScanHealthProvenance,
) -> Result<()> {
    let existing = tx
        .query_row(
            "SELECT status, health_policy_config_digest,
                    health_analyzer_version, health_finding_contract_version
               FROM scans WHERE id=?1",
            [scan_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()?
        .with_context(|| format!("scan {scan_id} was not found"))?;
    if existing.0 != "staging" {
        bail!("health provenance can only be bound while scan {scan_id} is staging");
    }
    let current = (
        existing.1.as_deref(),
        existing.2.as_deref(),
        existing.3.as_deref(),
    );
    let requested = (
        provenance.policy_config_digest.as_str(),
        provenance.analyzer_version.as_str(),
        provenance.finding_contract_version.as_str(),
    );
    match current {
        (None, None, None) => {
            let changed = tx.execute(
                "UPDATE scans
                    SET health_policy_config_digest=?2,
                        health_analyzer_version=?3,
                        health_finding_contract_version=?4
                  WHERE id=?1 AND status='staging'
                    AND health_policy_config_digest IS NULL
                    AND health_analyzer_version IS NULL
                    AND health_finding_contract_version IS NULL",
                params![scan_id, requested.0, requested.1, requested.2],
            )?;
            if changed != 1 {
                // Another writer may have bound the tuple after the
                // snapshot query above. Do not report success when the
                // compare-and-set affected no row: immutable binding is
                // part of the provenance contract.
                bail!(
                    "health provenance for scan {scan_id} was concurrently bound to a different tuple"
                );
            }
        }
        (Some(policy), Some(analyzer), Some(contract))
            if (policy, analyzer, contract) == requested => {}
        _ => {
            bail!("health provenance for scan {scan_id} is already bound to a different tuple")
        }
    }
    Ok(())
}

fn validate_scan_health_provenance(provenance: &ScanHealthProvenance) -> Result<()> {
    let policy = provenance.policy_config_digest.as_str();
    let valid_policy = policy.len() == "policy-config:sha256:".len() + 64
        && policy.starts_with("policy-config:sha256:")
        && policy["policy-config:sha256:".len()..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
    if !valid_policy {
        bail!("health policy config digest must be policy-config:sha256:<64 lowercase hex>");
    }
    for (name, value) in [
        (
            "health analyzer version",
            provenance.analyzer_version.as_str(),
        ),
        (
            "health finding contract version",
            provenance.finding_contract_version.as_str(),
        ),
    ] {
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            bail!("{name} is empty, oversized, or contains a control character");
        }
    }
    Ok(())
}

fn required_str<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .with_context(|| format!("event is missing string field {field}"))
}

fn required_object<'a>(value: &'a Value, field: &str) -> Result<&'a Value> {
    let child = value
        .get(field)
        .with_context(|| format!("event is missing object field {field}"))?;
    if !child.is_object() {
        bail!("event field {field} must be an object");
    }
    Ok(child)
}

fn insert_profile(tx: &Transaction<'_>, scan_id: &str, profile: &Value) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO profiles(scan_id, id, json) VALUES (?1, ?2, ?3)
         ON CONFLICT(scan_id, id) DO UPDATE SET json = excluded.json",
    )?
    .execute(params![
        scan_id,
        required_str(profile, "id")?,
        serde_json::to_string(profile)?
    ])?;
    Ok(())
}

fn insert_profile_coverage(tx: &Transaction<'_>, scan_id: &str, event: &Value) -> Result<()> {
    let profile_id = required_str(event, "profile_id")?;
    let coverage = required_object(event, "coverage")?;
    tx.prepare_cached(
        "INSERT INTO profile_coverage(scan_id, profile_id, json) VALUES (?1, ?2, ?3)
         ON CONFLICT(scan_id, profile_id) DO UPDATE SET json=excluded.json",
    )?
    .execute(params![
        scan_id,
        profile_id,
        serde_json::to_string(coverage)?
    ])?;
    Ok(())
}

fn insert_node(tx: &Transaction<'_>, scan_id: &str, node: &Value) -> Result<()> {
    let display_name = node
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or_else(|| required_str(node, "locator").unwrap_or("<unknown>"));
    let properties_json = match node.get("properties") {
        Some(value) => Cow::Owned(serde_json::to_string(value)?),
        None => Cow::Borrowed("{}"),
    };
    tx.prepare_cached(
        "INSERT INTO nodes(scan_id, id, kind, locator, display_name, properties_json, raw_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(scan_id, id) DO UPDATE SET
           kind=excluded.kind, locator=excluded.locator, display_name=excluded.display_name,
           properties_json=excluded.properties_json, raw_json=excluded.raw_json",
    )?
    .execute(params![
        scan_id,
        required_str(node, "id")?,
        required_str(node, "kind")?,
        required_str(node, "locator")?,
        display_name,
        properties_json.as_ref(),
        serde_json::to_string(node)?
    ])?;
    Ok(())
}

fn insert_site(tx: &Transaction<'_>, scan_id: &str, site: &Value) -> Result<()> {
    let id = required_str(site, "id")?;
    let is_new = upsert_site_row(tx, scan_id, id, site)?;
    insert_evidence(tx, scan_id, "site", id, site, !is_new)?;
    Ok(())
}

/// Insert a new site row via `INSERT OR IGNORE`; only on primary-key conflict
/// run `UPDATE` (and fall back to strict `INSERT` if `UPDATE` matches 0 rows
/// so foreign-key or CHECK errors are never masked). Returns `true` when the
/// row is newly inserted, letting the caller skip deleting prior evidence.
fn upsert_site_row(tx: &Transaction<'_>, scan_id: &str, id: &str, site: &Value) -> Result<bool> {
    let source = required_str(site, "source")?;
    let kind = required_str(site, "kind")?;
    let specifier = site.get("specifier").and_then(Value::as_str);
    let profile_id = required_str(site, "profile_id")?;
    let resolution_status = required_str(site, "resolution_status")?;
    let precision = site
        .get("precision")
        .and_then(Value::as_str)
        .unwrap_or("heuristic");
    let targets_json = match site.get("target_ids") {
        Some(value) => Cow::Owned(serde_json::to_string(value)?),
        None => Cow::Borrowed("[]"),
    };
    let condition_json = match site.get("condition") {
        Some(value) => Cow::Owned(serde_json::to_string(value)?),
        None => Cow::Borrowed(default_condition_json()),
    };
    let reason = site.get("reason").and_then(Value::as_str);
    let raw_json = serialize_graph_object_without_evidence(site)?;

    let inserted = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO sites(scan_id, id, source, kind, specifier, profile_id,
                               resolution_status, precision, condition_json, target_ids_json,
                               reason, raw_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?
        .execute(params![
            scan_id,
            id,
            source,
            kind,
            specifier,
            profile_id,
            resolution_status,
            precision,
            condition_json.as_ref(),
            targets_json.as_ref(),
            reason,
            &raw_json,
        ])?;
    if inserted == 1 {
        return Ok(true);
    }
    let updated = tx
        .prepare_cached(
            "UPDATE sites
                SET source=?3, kind=?4, specifier=?5, profile_id=?6,
                    resolution_status=?7, precision=?8, condition_json=?9,
                    target_ids_json=?10, reason=?11, raw_json=?12
              WHERE scan_id=?1 AND id=?2",
        )?
        .execute(params![
            scan_id,
            id,
            source,
            kind,
            specifier,
            profile_id,
            resolution_status,
            precision,
            condition_json.as_ref(),
            targets_json.as_ref(),
            reason,
            &raw_json,
        ])?;
    if updated == 0 {
        tx.prepare_cached(
            "INSERT INTO sites(scan_id, id, source, kind, specifier, profile_id,
                               resolution_status, precision, condition_json, target_ids_json,
                               reason, raw_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?
        .execute(params![
            scan_id,
            id,
            source,
            kind,
            specifier,
            profile_id,
            resolution_status,
            precision,
            condition_json.as_ref(),
            targets_json.as_ref(),
            reason,
            &raw_json,
        ])?;
    }
    Ok(false)
}

fn insert_edge(tx: &Transaction<'_>, scan_id: &str, edge: &Value) -> Result<()> {
    let id = required_str(edge, "id")?;
    let is_new = upsert_edge_row(tx, scan_id, id, edge)?;
    insert_evidence(tx, scan_id, "edge", id, edge, !is_new)?;
    Ok(())
}

/// Insert a new edge row via `INSERT OR IGNORE`; only on primary-key conflict
/// run `UPDATE` (and fall back to strict `INSERT` if `UPDATE` matches 0 rows
/// so foreign-key or CHECK errors are never masked). Returns `true` when the
/// row is newly inserted.
fn upsert_edge_row(tx: &Transaction<'_>, scan_id: &str, id: &str, edge: &Value) -> Result<bool> {
    let site_id = edge.get("site_id").and_then(Value::as_str);
    let source = required_str(edge, "source")?;
    let target = required_str(edge, "target")?;
    let kind = required_str(edge, "kind")?;
    let phase = edge
        .get("phase")
        .and_then(Value::as_str)
        .unwrap_or("source");
    let environment = edge
        .get("environment")
        .and_then(Value::as_str)
        .unwrap_or("any");
    let profile_id = required_str(edge, "profile_id")?;
    let resolution_status = required_str(edge, "resolution_status")?;
    let precision = required_str(edge, "precision")?;
    let condition_json = match edge.get("condition") {
        Some(value) => Cow::Owned(serde_json::to_string(value)?),
        None => Cow::Borrowed(default_condition_json()),
    };
    let generated = edge
        .get("generated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let raw_json = serialize_graph_object_without_evidence(edge)?;

    let inserted = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO edges(scan_id, id, site_id, source, target, kind, phase, environment,
                               profile_id, resolution_status, precision, condition_json, generated, raw_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?
        .execute(params![
            scan_id,
            id,
            site_id,
            source,
            target,
            kind,
            phase,
            environment,
            profile_id,
            resolution_status,
            precision,
            condition_json.as_ref(),
            generated,
            &raw_json,
        ])?;
    if inserted == 1 {
        return Ok(true);
    }
    let updated = tx
        .prepare_cached(
            "UPDATE edges
                SET site_id=?3, source=?4, target=?5, kind=?6, phase=?7, environment=?8,
                    profile_id=?9, resolution_status=?10, precision=?11,
                    condition_json=?12, generated=?13, raw_json=?14
              WHERE scan_id=?1 AND id=?2",
        )?
        .execute(params![
            scan_id,
            id,
            site_id,
            source,
            target,
            kind,
            phase,
            environment,
            profile_id,
            resolution_status,
            precision,
            condition_json.as_ref(),
            generated,
            &raw_json,
        ])?;
    if updated == 0 {
        tx.prepare_cached(
            "INSERT INTO edges(scan_id, id, site_id, source, target, kind, phase, environment,
                               profile_id, resolution_status, precision, condition_json, generated, raw_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?
        .execute(params![
            scan_id,
            id,
            site_id,
            source,
            target,
            kind,
            phase,
            environment,
            profile_id,
            resolution_status,
            precision,
            condition_json.as_ref(),
            generated,
            &raw_json,
        ])?;
    }
    Ok(false)
}

// Evidence is authoritative in the normalized evidence table. Keeping an
// empty wire field preserves typed raw-record decoding without storing every
// multi-kilobyte payload a second time inside sites and edges.
struct GraphObjectWithoutEvidence<'a>(&'a serde_json::Map<String, Value>);

impl Serialize for GraphObjectWithoutEvidence<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let has_evidence = self.0.contains_key("evidence");
        let mut map = serializer.serialize_map(Some(self.0.len() + usize::from(!has_evidence)))?;
        for (key, value) in self.0 {
            if key == "evidence" {
                map.serialize_entry(key, &[] as &[Value])?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        if !has_evidence {
            map.serialize_entry("evidence", &[] as &[Value])?;
        }
        map.end()
    }
}

fn serialize_graph_object_without_evidence(object: &Value) -> Result<String> {
    let object = object
        .as_object()
        .context("graph record must be a JSON object")?;
    Ok(serde_json::to_string(&GraphObjectWithoutEvidence(object))?)
}

fn insert_evidence(
    tx: &Transaction<'_>,
    scan_id: &str,
    owner_type: &str,
    owner_id: &str,
    object: &Value,
    replace_existing: bool,
) -> Result<()> {
    if replace_existing {
        tx.prepare_cached(
            "DELETE FROM evidence WHERE scan_id=?1 AND owner_type=?2 AND owner_id=?3",
        )?
        .execute(params![scan_id, owner_type, owner_id])?;
    }
    let evidence = object
        .get("evidence")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if evidence.is_empty() {
        return Ok(());
    }
    let mut statement = tx.prepare_cached(
        "INSERT INTO evidence(scan_id, owner_type, owner_id, ordinal, kind, extractor,
                              extractor_version, path, start_line, start_column,
                              end_line, end_column, raw_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    for (ordinal, item) in evidence.iter().enumerate() {
        statement.execute(params![
            scan_id,
            owner_type,
            owner_id,
            ordinal as i64,
            item.get("kind").and_then(Value::as_str).unwrap_or("source"),
            item.get("extractor")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            item.get("extractor_version")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0"),
            item.get("path").and_then(Value::as_str).unwrap_or(""),
            item.get("start_line").and_then(Value::as_u64).unwrap_or(1),
            item.get("start_column")
                .and_then(Value::as_u64)
                .unwrap_or(1),
            item.get("end_line").and_then(Value::as_u64).unwrap_or(1),
            item.get("end_column").and_then(Value::as_u64).unwrap_or(1),
            serde_json::to_string(item)?
        ])?;
    }
    Ok(())
}

fn insert_diagnostic(
    tx: &Transaction<'_>,
    scan_id: &str,
    adapter: &str,
    diagnostic: &Value,
    next_diagnostic_ordinal: &mut Option<i64>,
) -> Result<()> {
    let ordinal = match *next_diagnostic_ordinal {
        Some(next) => next,
        None => {
            let next: i64 = tx
                .prepare_cached(
                    "SELECT COALESCE(MAX(ordinal), -1) + 1 FROM diagnostics WHERE scan_id = ?1",
                )?
                .query_row([scan_id], |row| row.get(0))?;
            *next_diagnostic_ordinal = Some(next);
            next
        }
    };
    let id = match diagnostic.get("id").and_then(Value::as_str) {
        Some(existing) => Cow::Borrowed(existing),
        None => Cow::Owned(format!("diagnostic:{scan_id}:{ordinal}")),
    };
    let severity = diagnostic
        .get("severity")
        .and_then(Value::as_str)
        .unwrap_or("warning");
    let code = diagnostic
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let message = diagnostic
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unknown diagnostic");
    let path = diagnostic.get("path").and_then(Value::as_str);
    let raw_json = serde_json::to_string(diagnostic)?;

    let inserted = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO diagnostics(
                 scan_id, ordinal, id, severity, code, message, path, adapter, raw_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?
        .execute(params![
            scan_id,
            ordinal,
            id.as_ref(),
            severity,
            code,
            message,
            path,
            adapter,
            &raw_json,
        ])?;
    let is_new = if inserted == 1 {
        *next_diagnostic_ordinal = Some(ordinal.saturating_add(1));
        true
    } else {
        let updated = tx
            .prepare_cached(
                "UPDATE diagnostics
                    SET severity=?3, code=?4, message=?5, path=?6, adapter=?7, raw_json=?8
                  WHERE scan_id=?1 AND id=?2",
            )?
            .execute(params![
                scan_id,
                id.as_ref(),
                severity,
                code,
                message,
                path,
                adapter,
                &raw_json,
            ])?;
        if updated == 0 {
            tx.prepare_cached(
                "INSERT INTO diagnostics(
                     scan_id, ordinal, id, severity, code, message, path, adapter, raw_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?
            .execute(params![
                scan_id,
                ordinal,
                id.as_ref(),
                severity,
                code,
                message,
                path,
                adapter,
                &raw_json,
            ])?;
        }
        false
    };
    insert_evidence(tx, scan_id, "diagnostic", id.as_ref(), diagnostic, !is_new)?;
    Ok(())
}

fn insert_file_coverage(
    tx: &Transaction<'_>,
    scan_id: &str,
    adapter: &str,
    event: &Value,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO file_coverage(scan_id, path, discovered_sites, emitted_sites, skipped_sites, skipped, reason, adapter)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(scan_id, adapter, path) DO UPDATE SET
           discovered_sites=excluded.discovered_sites, emitted_sites=excluded.emitted_sites,
           skipped_sites=excluded.skipped_sites, skipped=excluded.skipped, reason=excluded.reason",
    )?
    .execute(params![
        scan_id,
        required_str(event, "path")?,
        event.get("discovered_sites").and_then(Value::as_u64).unwrap_or(0),
        event.get("emitted_sites").and_then(Value::as_u64).unwrap_or(0),
        event.get("skipped_sites").and_then(Value::as_u64).unwrap_or(0),
        event.get("skipped").and_then(Value::as_bool).unwrap_or(false),
        event.get("reason").and_then(Value::as_str),
        adapter
    ])?;
    Ok(())
}

enum CompletedSnapshotLayerShape {
    NotFound,
    Invalid,
    PlainScan(String),
    Layered,
}

fn classify_completed_snapshot_layers(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<CompletedSnapshotLayerShape> {
    let row = connection
        .prepare_cached(
            "SELECT snapshot.scan_id,
                    snapshot.source_kind,
                    snapshot.build_attempt_id,
                    snapshot.runtime_session_set_json,
                    scan.id IS NOT NULL,
                    scan.parent_snapshot_id,
                    EXISTS(SELECT 1 FROM profiles WHERE scan_id=snapshot.scan_id),
                    (SELECT COUNT(*) FROM incremental_deltas
                      WHERE scan_id=snapshot.scan_id AND status='applied')
               FROM completed_snapshots AS snapshot
               LEFT JOIN scans AS scan ON scan.id=snapshot.scan_id
              WHERE snapshot.id=?1 AND snapshot.status='completed'",
        )?
        .query_row([snapshot_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, bool>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, bool>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })
        .optional()?;
    let Some((
        scan_id,
        source_kind,
        build_attempt_id,
        runtime_session_set_json,
        scan_exists,
        scan_parent_snapshot_id,
        has_profiles,
        applied_deltas,
    )) = row
    else {
        return Ok(CompletedSnapshotLayerShape::NotFound);
    };
    if !scan_exists {
        return Ok(CompletedSnapshotLayerShape::Invalid);
    }
    let is_semantic_noop = build_attempt_id.is_none()
        && runtime_session_set_json == "[]"
        && scan_parent_snapshot_id.is_some()
        && !has_profiles
        && applied_deltas == 1;
    let is_plain = source_kind == "scan"
        && build_attempt_id.is_none()
        && runtime_session_set_json == "[]"
        && !is_semantic_noop;
    if is_plain {
        Ok(CompletedSnapshotLayerShape::PlainScan(scan_id))
    } else {
        Ok(CompletedSnapshotLayerShape::Layered)
    }
}

/// Fast path for paged node lookups on a plain unlayered scan snapshot:
/// `nodes` already has primary key `(scan_id, id)` in `COLLATE BINARY` order,
/// so no layer CTE, window function, or temp B-tree sort is needed.
fn plain_scan_nodes_page(
    connection: &Connection,
    scan_id: &str,
    query: &str,
    match_mode: NodeTextMatch,
    kinds: &[String],
    offset: i64,
    limit: i64,
) -> Result<StorePage<NodeSummaryRecord>> {
    let mut where_clauses = vec!["scan_id=?1".to_owned()];
    let mut kinds_json_storage = None::<String>;
    let mut filter_params: Vec<&dyn rusqlite::ToSql> = vec![&scan_id];

    if kinds.len() == 1 {
        filter_params.push(&kinds[0]);
        where_clauses.push(format!("kind=?{}", filter_params.len()));
    } else if !kinds.is_empty() {
        let json = serde_json::to_string(kinds)?;
        kinds_json_storage = Some(json);
    }
    if let Some(kinds_json) = kinds_json_storage.as_ref() {
        filter_params.push(kinds_json);
        where_clauses.push(format!(
            "kind IN (SELECT CAST(value AS TEXT) FROM json_each(?{}))",
            filter_params.len()
        ));
    }

    let match_all_text =
        query.is_empty() && matches!(match_mode, NodeTextMatch::Contains | NodeTextMatch::Prefix);
    if !match_all_text {
        filter_params.push(&query);
        let q = filter_params.len();
        let text_clause = match match_mode {
            NodeTextMatch::Exact => {
                format!("(id=?{q} OR kind=?{q} OR locator=?{q} OR display_name=?{q})")
            }
            NodeTextMatch::Prefix => format!(
                "(substr(id, 1, length(?{q}))=?{q}
                  OR substr(kind, 1, length(?{q}))=?{q}
                  OR substr(locator, 1, length(?{q}))=?{q}
                  OR substr(display_name, 1, length(?{q}))=?{q})"
            ),
            NodeTextMatch::Contains => format!(
                "(instr(id, ?{q})>0 OR instr(kind, ?{q})>0
                  OR instr(locator, ?{q})>0 OR instr(display_name, ?{q})>0)"
            ),
        };
        where_clauses.push(text_clause);
    }

    let where_sql = where_clauses.join(" AND ");
    let limit_idx = filter_params.len() + 1;
    let offset_idx = filter_params.len() + 2;
    let page_sql = format!(
        "SELECT id, kind, locator, display_name
           FROM nodes
          WHERE {where_sql}
          ORDER BY id COLLATE BINARY
          LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
    );
    let mut page_params = filter_params.clone();
    page_params.push(&limit);
    page_params.push(&offset);
    let mut statement = connection.prepare_cached(&page_sql)?;
    let items = statement
        .query_map(page_params.as_slice(), |row| {
            Ok(NodeSummaryRecord {
                id: row.get(0)?,
                kind: row.get(1)?,
                locator: row.get(2)?,
                display_name: row.get(3)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let total_items = if (items.len() as i64) < limit && (offset == 0 || !items.is_empty()) {
        (offset as u64).saturating_add(items.len() as u64)
    } else {
        let count_sql = format!("SELECT COUNT(*) FROM nodes WHERE {where_sql}");
        connection
            .prepare_cached(&count_sql)?
            .query_row(filter_params.as_slice(), |row| row.get::<_, u64>(0))?
    };
    Ok(StorePage { items, total_items })
}

/// Layered single-node lookup pushing `id=?2` inside every layer branch and
/// probing semantic no-op overlay nodes directly by primary key instead of
/// materializing and window-ranking all N nodes.
fn completed_snapshot_single_node_layered(
    connection: &Connection,
    snapshot_id: &str,
    node_id: &str,
) -> Result<Option<NodeSummaryRecord>> {
    let sql = concat!(
        completed_snapshot_layers_sql!(),
        r#"
single_node_candidates(
    id, kind, locator, display_name,
    layer_depth, source_order, collection_order, item_order
) AS (
    SELECT node.id, node.kind, node.locator, node.display_name,
           layer.depth, 0, 0, node.rowid
      FROM snapshot_layers AS layer
      JOIN nodes AS node ON node.scan_id=layer.scan_id AND node.id=?2
     WHERE layer.follow_parent=0 AND layer.cycle=0
    UNION ALL
    SELECT json_extract(item.value, '$.id'),
           json_extract(item.value, '$.kind'),
           json_extract(item.value, '$.locator'),
           json_extract(item.value, '$.display_name'),
           layer.depth, 1, 0, CAST(item.key AS INTEGER)
      FROM applicable_build_layers AS layer
     CROSS JOIN build_attempts AS attempt ON attempt.id=layer.build_attempt_id
      JOIN json_each(attempt.delta_json, '$.nodes') AS item
     WHERE attempt.base_scan_id=layer.scan_id
       AND attempt.status='completed'
       AND attempt.delta_json IS NOT NULL
       AND json_extract(item.value, '$.id')=?2
    UNION ALL
    SELECT json_extract(node.raw_json, '$.id'),
           json_extract(node.raw_json, '$.kind'),
           json_extract(node.raw_json, '$.locator'),
           json_extract(node.raw_json, '$.display_name'),
           session.layer_depth, 2, session.session_ordinal, node.rowid
      FROM runtime_layer_sessions AS session
      JOIN runtime_nodes AS node ON node.session_id=session.session_id
     WHERE json_extract(node.raw_json, '$.id')=?2
),
semantic_overlay_nodes AS (
    SELECT layer.depth AS overlay_depth,
           overlay.id AS overlay_id,
           overlay.kind AS overlay_kind,
           overlay.locator AS overlay_locator,
           overlay.display_name AS overlay_display_name
      FROM snapshot_layers AS layer
      JOIN nodes AS overlay ON overlay.scan_id=layer.scan_id
     WHERE layer.semantic_noop=1
),
semantic_parent_raw AS (
    SELECT ov.overlay_depth, ov.overlay_id, ov.overlay_kind, ov.overlay_locator,
           ov.overlay_display_name,
           node.kind AS parent_kind, node.locator AS parent_locator,
           node.display_name AS parent_display_name,
           parent_layer.depth AS layer_depth, 0 AS source_order,
           0 AS collection_order, node.rowid AS item_order
      FROM semantic_overlay_nodes AS ov
      JOIN snapshot_layers AS parent_layer
        ON parent_layer.depth>ov.overlay_depth
       AND parent_layer.follow_parent=0 AND parent_layer.cycle=0
      JOIN nodes AS node
        ON node.scan_id=parent_layer.scan_id AND node.id=ov.overlay_id
    UNION ALL
    SELECT ov.overlay_depth, ov.overlay_id, ov.overlay_kind, ov.overlay_locator,
           ov.overlay_display_name,
           json_extract(item.value, '$.kind'),
           json_extract(item.value, '$.locator'),
           json_extract(item.value, '$.display_name'),
           parent_layer.depth, 1, 0, CAST(item.key AS INTEGER)
      FROM semantic_overlay_nodes AS ov
      JOIN applicable_build_layers AS parent_layer
        ON parent_layer.depth>ov.overlay_depth
     CROSS JOIN build_attempts AS attempt ON attempt.id=parent_layer.build_attempt_id
      JOIN json_each(attempt.delta_json, '$.nodes') AS item
     WHERE attempt.base_scan_id=parent_layer.scan_id
       AND attempt.status='completed'
       AND attempt.delta_json IS NOT NULL
       AND json_extract(item.value, '$.id')=ov.overlay_id
    UNION ALL
    SELECT ov.overlay_depth, ov.overlay_id, ov.overlay_kind, ov.overlay_locator,
           ov.overlay_display_name,
           json_extract(node.raw_json, '$.kind'),
           json_extract(node.raw_json, '$.locator'),
           json_extract(node.raw_json, '$.display_name'),
           session.layer_depth, 2, session.session_ordinal, node.rowid
      FROM semantic_overlay_nodes AS ov
      JOIN runtime_layer_sessions AS session
        ON session.layer_depth>ov.overlay_depth
      JOIN runtime_nodes AS node ON node.session_id=session.session_id
     WHERE json_extract(node.raw_json, '$.id')=ov.overlay_id
),
semantic_parent_candidates AS (
    SELECT overlay_depth, overlay_id, overlay_kind, overlay_locator,
           overlay_display_name, parent_kind, parent_locator, parent_display_name,
           ROW_NUMBER() OVER (
       PARTITION BY overlay_depth, overlay_id
       ORDER BY layer_depth DESC, source_order, collection_order, item_order
           ) AS precedence
      FROM semantic_parent_raw
),
projection_state(target_exists, integrity_valid) AS (
    SELECT EXISTS(SELECT 1 FROM snapshot_layers WHERE depth=0),
           CASE
       WHEN NOT EXISTS(SELECT 1 FROM snapshot_layers WHERE depth=0) THEN 0
       WHEN EXISTS(
           SELECT 1 FROM snapshot_layers
            WHERE cycle=1 OR scan_exists=0
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM snapshot_layers AS layer
            WHERE layer.follow_parent=1
              AND (
                  layer.parent_snapshot_id IS NULL
                  OR NOT EXISTS (
                      SELECT 1 FROM snapshot_layers AS parent
                       WHERE parent.depth=layer.depth + 1
                  )
              )
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM snapshot_layers AS layer
            WHERE layer.semantic_noop=1
              AND (
                  layer.parent_snapshot_id IS NOT layer.scan_parent_snapshot_id
                  OR (SELECT COUNT(*) FROM nodes
                       WHERE scan_id=layer.scan_id) != 1
                  OR EXISTS (
                      SELECT 1 FROM nodes
                       WHERE scan_id=layer.scan_id
                         AND json_valid(properties_json)=0
                  )
                  OR NOT EXISTS (
                      SELECT 1
                        FROM semantic_parent_candidates AS parent
                       WHERE parent.overlay_depth=layer.depth
                         AND parent.precedence=1
                         AND parent.overlay_kind=parent.parent_kind
                         AND parent.overlay_locator=parent.parent_locator
                         AND parent.overlay_display_name=parent.parent_display_name
                  )
              )
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM applicable_build_layers AS layer
             LEFT JOIN build_attempts AS attempt
               ON attempt.id=layer.build_attempt_id
              AND attempt.base_scan_id=layer.scan_id
              AND attempt.status='completed'
            WHERE attempt.id IS NULL
               OR attempt.delta_json IS NULL
               OR json_valid(attempt.delta_json)=0
               OR json_type(attempt.delta_json, '$.profiles')!='array'
               OR json_type(attempt.delta_json, '$.nodes')!='array'
               OR json_type(attempt.delta_json, '$.sites')!='array'
               OR json_type(attempt.delta_json, '$.edges')!='array'
               OR json_type(attempt.delta_json, '$.evidence')!='array'
               OR json_type(attempt.delta_json, '$.diagnostics')!='array'
               OR json_type(attempt.delta_json, '$.coverage')!='object'
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM applicable_build_layers AS layer
            CROSS JOIN build_attempts AS attempt ON attempt.id=layer.build_attempt_id
             JOIN json_each(attempt.delta_json, '$.nodes') AS node
            WHERE json_type(node.value, '$.id')!='text'
               OR json_type(node.value, '$.kind')!='text'
               OR json_type(node.value, '$.locator')!='text'
               OR json_type(node.value, '$.display_name')!='text'
               OR json_type(node.value, '$.properties') IS NULL
       ) THEN 0
       WHEN EXISTS(
           SELECT 1 FROM snapshot_layers AS layer
            WHERE json_valid(layer.runtime_session_set_json)=0
               OR json_type(layer.runtime_session_set_json)!='array'
               OR EXISTS (
                   SELECT 1 FROM json_each(layer.runtime_session_set_json)
                    WHERE type!='text'
               )
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM runtime_layer_sessions AS earlier
             JOIN runtime_layer_sessions AS later
               ON later.layer_depth=earlier.layer_depth
              AND later.session_ordinal>earlier.session_ordinal
            WHERE earlier.session_id>=later.session_id
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM runtime_layer_sessions AS layer
             LEFT JOIN runtime_sessions AS session
               ON session.id=layer.session_id
            WHERE session.id IS NULL
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM runtime_layer_sessions AS layer
             JOIN runtime_nodes AS node ON node.session_id=layer.session_id
            WHERE json_valid(node.raw_json)=0
               OR json_type(node.raw_json, '$.id')!='text'
               OR json_type(node.raw_json, '$.kind')!='text'
               OR json_type(node.raw_json, '$.locator')!='text'
               OR json_type(node.raw_json, '$.display_name')!='text'
               OR json_type(node.raw_json, '$.properties') IS NULL
       ) THEN 0
       ELSE 1
           END
),
best_node AS (
    SELECT id, kind, locator, display_name
      FROM single_node_candidates
     ORDER BY layer_depth DESC, source_order, collection_order, item_order
     LIMIT 1
)
SELECT state.target_exists, state.integrity_valid,
       node.id, node.kind, node.locator, node.display_name
  FROM projection_state AS state
  LEFT JOIN best_node AS node ON state.integrity_valid=1
"#
    );
    let (target_exists, integrity_valid, id, kind, locator, display_name): (
        bool,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = connection
        .prepare_cached(sql)?
        .query_row(params![snapshot_id, node_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?;
    if !target_exists {
        bail!("completed snapshot {snapshot_id} was not found");
    }
    if !integrity_valid {
        bail!("completed snapshot {snapshot_id} node projection failed integrity validation");
    }
    match (id, kind, locator, display_name) {
        (Some(id), Some(kind), Some(locator), Some(display_name)) => Ok(Some(NodeSummaryRecord {
            id,
            kind,
            locator,
            display_name,
        })),
        _ => Ok(None),
    }
}

/// Run the node page query for one completed snapshot. The caller verifies
/// the snapshot's storage seal in the same read transaction.
fn completed_snapshot_nodes_page(
    connection: &Connection,
    snapshot_id: &str,
    query: &str,
    match_mode: NodeTextMatch,
    kinds: &str,
    offset: i64,
    limit: i64,
) -> Result<StorePage<NodeSummaryRecord>> {
    let sql = concat!(
        completed_snapshot_layers_sql!(),
        r#"
node_candidates(
    id, kind, locator, display_name,
    layer_depth, source_order, collection_order, item_order
) AS (
    SELECT node.id, node.kind, node.locator, node.display_name,
           layer.depth, 0, 0, node.rowid
      FROM snapshot_layers AS layer
      JOIN nodes AS node ON node.scan_id=layer.scan_id
     WHERE layer.follow_parent=0 AND layer.cycle=0
    UNION ALL
    SELECT json_extract(item.value, '$.id'),
           json_extract(item.value, '$.kind'),
           json_extract(item.value, '$.locator'),
           json_extract(item.value, '$.display_name'),
           layer.depth, 1, 0, CAST(item.key AS INTEGER)
      FROM applicable_build_layers AS layer
     CROSS JOIN build_attempts AS attempt ON attempt.id=layer.build_attempt_id
      JOIN json_each(attempt.delta_json, '$.nodes') AS item
     WHERE attempt.base_scan_id=layer.scan_id
       AND attempt.status='completed'
       AND attempt.delta_json IS NOT NULL
    UNION ALL
    SELECT json_extract(node.raw_json, '$.id'),
           json_extract(node.raw_json, '$.kind'),
           json_extract(node.raw_json, '$.locator'),
           json_extract(node.raw_json, '$.display_name'),
           session.layer_depth, 2, session.session_ordinal, node.rowid
      FROM runtime_layer_sessions AS session
      JOIN runtime_nodes AS node ON node.session_id=session.session_id
),
ranked_nodes AS (
    SELECT id, kind, locator, display_name,
           ROW_NUMBER() OVER (
       PARTITION BY id
       ORDER BY layer_depth DESC, source_order,
                collection_order, item_order
           ) AS precedence
      FROM node_candidates
),
semantic_parent_candidates AS (
    SELECT layer.depth AS overlay_depth,
           overlay.id AS overlay_id,
           overlay.kind AS overlay_kind,
           overlay.locator AS overlay_locator,
           overlay.display_name AS overlay_display_name,
           candidate.kind AS parent_kind,
           candidate.locator AS parent_locator,
           candidate.display_name AS parent_display_name,
           ROW_NUMBER() OVER (
       PARTITION BY layer.depth, overlay.id
       ORDER BY candidate.layer_depth DESC, candidate.source_order,
                candidate.collection_order, candidate.item_order
           ) AS precedence
      FROM snapshot_layers AS layer
      JOIN nodes AS overlay ON overlay.scan_id=layer.scan_id
      JOIN node_candidates AS candidate
        ON candidate.id=overlay.id AND candidate.layer_depth>layer.depth
     WHERE layer.semantic_noop=1
),
projection_state(target_exists, integrity_valid) AS (
    SELECT EXISTS(SELECT 1 FROM snapshot_layers WHERE depth=0),
           CASE
       WHEN NOT EXISTS(SELECT 1 FROM snapshot_layers WHERE depth=0) THEN 0
       WHEN EXISTS(
           SELECT 1 FROM snapshot_layers
            WHERE cycle=1 OR scan_exists=0
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM snapshot_layers AS layer
            WHERE layer.follow_parent=1
              AND (
                  layer.parent_snapshot_id IS NULL
                  OR NOT EXISTS (
                      SELECT 1 FROM snapshot_layers AS parent
                       WHERE parent.depth=layer.depth + 1
                  )
              )
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM snapshot_layers AS layer
            WHERE layer.semantic_noop=1
              AND (
                  layer.parent_snapshot_id IS NOT layer.scan_parent_snapshot_id
                  OR (SELECT COUNT(*) FROM nodes
                       WHERE scan_id=layer.scan_id) != 1
                  OR EXISTS (
                      SELECT 1 FROM nodes
                       WHERE scan_id=layer.scan_id
                         AND json_valid(properties_json)=0
                  )
                  OR NOT EXISTS (
                      SELECT 1
                        FROM semantic_parent_candidates AS parent
                       WHERE parent.overlay_depth=layer.depth
                         AND parent.precedence=1
                         AND parent.overlay_kind=parent.parent_kind
                         AND parent.overlay_locator=parent.parent_locator
                         AND parent.overlay_display_name=parent.parent_display_name
                  )
              )
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM applicable_build_layers AS layer
             LEFT JOIN build_attempts AS attempt
               ON attempt.id=layer.build_attempt_id
              AND attempt.base_scan_id=layer.scan_id
              AND attempt.status='completed'
            WHERE attempt.id IS NULL
               OR attempt.delta_json IS NULL
               OR json_valid(attempt.delta_json)=0
               OR json_type(attempt.delta_json, '$.profiles')!='array'
               OR json_type(attempt.delta_json, '$.nodes')!='array'
               OR json_type(attempt.delta_json, '$.sites')!='array'
               OR json_type(attempt.delta_json, '$.edges')!='array'
               OR json_type(attempt.delta_json, '$.evidence')!='array'
               OR json_type(attempt.delta_json, '$.diagnostics')!='array'
               OR json_type(attempt.delta_json, '$.coverage')!='object'
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM applicable_build_layers AS layer
            CROSS JOIN build_attempts AS attempt ON attempt.id=layer.build_attempt_id
             JOIN json_each(attempt.delta_json, '$.nodes') AS node
            WHERE json_type(node.value, '$.id')!='text'
               OR json_type(node.value, '$.kind')!='text'
               OR json_type(node.value, '$.locator')!='text'
               OR json_type(node.value, '$.display_name')!='text'
               OR json_type(node.value, '$.properties') IS NULL
       ) THEN 0
       WHEN EXISTS(
           SELECT 1 FROM snapshot_layers AS layer
            WHERE json_valid(layer.runtime_session_set_json)=0
               OR json_type(layer.runtime_session_set_json)!='array'
               OR EXISTS (
                   SELECT 1 FROM json_each(layer.runtime_session_set_json)
                    WHERE type!='text'
               )
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM runtime_layer_sessions AS earlier
             JOIN runtime_layer_sessions AS later
               ON later.layer_depth=earlier.layer_depth
              AND later.session_ordinal>earlier.session_ordinal
            WHERE earlier.session_id>=later.session_id
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM runtime_layer_sessions AS layer
             LEFT JOIN runtime_sessions AS session
               ON session.id=layer.session_id
            WHERE session.id IS NULL
       ) THEN 0
       WHEN EXISTS(
           SELECT 1
             FROM runtime_layer_sessions AS layer
             JOIN runtime_nodes AS node ON node.session_id=layer.session_id
            WHERE json_valid(node.raw_json)=0
               OR json_type(node.raw_json, '$.id')!='text'
               OR json_type(node.raw_json, '$.kind')!='text'
               OR json_type(node.raw_json, '$.locator')!='text'
               OR json_type(node.raw_json, '$.display_name')!='text'
               OR json_type(node.raw_json, '$.properties') IS NULL
       ) THEN 0
       ELSE 1
           END
),
filtered_nodes AS (
    SELECT id, kind, locator, display_name
      FROM ranked_nodes
     WHERE precedence=1
       AND (
           json_array_length(?4)=0
           OR kind IN (SELECT CAST(value AS TEXT) FROM json_each(?4))
       )
       AND CASE ?3
           WHEN 'exact' THEN
       id=?2 OR kind=?2 OR locator=?2 OR display_name=?2
           WHEN 'prefix' THEN
       substr(id, 1, length(?2))=?2
       OR substr(kind, 1, length(?2))=?2
       OR substr(locator, 1, length(?2))=?2
       OR substr(display_name, 1, length(?2))=?2
           WHEN 'contains' THEN
       instr(id, ?2)>0 OR instr(kind, ?2)>0
       OR instr(locator, ?2)>0 OR instr(display_name, ?2)>0
           ELSE 0
       END
),
total AS (
    SELECT COUNT(*) AS item_count FROM filtered_nodes
),
paged AS (
    SELECT id, kind, locator, display_name
      FROM filtered_nodes
     ORDER BY id COLLATE BINARY
     LIMIT ?5 OFFSET ?6
)
SELECT page.id, page.kind, page.locator, page.display_name, total.item_count,
       state.target_exists, state.integrity_valid
  FROM paged AS page CROSS JOIN total CROSS JOIN projection_state AS state
 WHERE state.integrity_valid=1
UNION ALL
SELECT NULL, NULL, NULL, NULL,
       CASE WHEN state.integrity_valid=1 THEN total.item_count ELSE 0 END,
       state.target_exists, state.integrity_valid
  FROM total CROSS JOIN projection_state AS state
 WHERE state.integrity_valid=0 OR NOT EXISTS (SELECT 1 FROM paged)
ORDER BY id COLLATE BINARY
"#
    );
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params![
        snapshot_id,
        query,
        match_mode.as_str(),
        kinds,
        limit,
        offset
    ])?;
    let mut items = Vec::new();
    let mut total_items = None;
    let mut target_exists = None;
    let mut integrity_valid = None;
    while let Some(row) = rows.next()? {
        total_items = Some(row.get::<_, u64>(4)?);
        target_exists = Some(row.get::<_, bool>(5)?);
        integrity_valid = Some(row.get::<_, bool>(6)?);
        let Some(id) = row.get::<_, Option<String>>(0)? else {
            continue;
        };
        items.push(NodeSummaryRecord {
            id,
            kind: row.get(1)?,
            locator: row.get(2)?,
            display_name: row.get(3)?,
        });
    }
    if !target_exists.unwrap_or(false) {
        bail!("completed snapshot {snapshot_id} was not found");
    }
    if !integrity_valid.unwrap_or(false) {
        bail!("completed snapshot {snapshot_id} node projection failed integrity validation");
    }
    let total_items = total_items.context("completed snapshot node projection was empty")?;
    Ok(StorePage { items, total_items })
}

/// Read the effective properties of one node in a completed snapshot, with
/// the same layer precedence as the canonical loader: a semantic no-op
/// overlay replaces the inherited node (the shallowest overlay wins), and
/// otherwise the first layer that recorded the node wins over later build and
/// runtime overlays. The caller verifies the storage seal and the projection
/// integrity in the same read transaction.
fn completed_snapshot_node_properties(
    connection: &Connection,
    snapshot_id: &str,
    node_id: &str,
) -> Result<Option<Value>> {
    let sql = concat!(
        completed_snapshot_layers_sql!(),
        r#"
property_candidates(
    properties_json, overlay_rank, layer_rank,
    source_order, collection_order, item_order
) AS (
    SELECT node.properties_json, 0, layer.depth, 0, 0, 0
      FROM snapshot_layers AS layer
      JOIN nodes AS node ON node.scan_id=layer.scan_id AND node.id=?2
     WHERE layer.semantic_noop=1 AND layer.cycle=0
    UNION ALL
    SELECT node.properties_json, 1, -layer.depth, 0, 0, node.rowid
      FROM snapshot_layers AS layer
      JOIN nodes AS node ON node.scan_id=layer.scan_id AND node.id=?2
     WHERE layer.follow_parent=0 AND layer.cycle=0
    UNION ALL
    SELECT item.value -> '$.properties', 1, -layer.depth, 1, 0,
           CAST(item.key AS INTEGER)
      FROM applicable_build_layers AS layer
     CROSS JOIN build_attempts AS attempt ON attempt.id=layer.build_attempt_id
      JOIN json_each(attempt.delta_json, '$.nodes') AS item
     WHERE attempt.base_scan_id=layer.scan_id
       AND attempt.status='completed'
       AND attempt.delta_json IS NOT NULL
       AND json_extract(item.value, '$.id')=?2
    UNION ALL
    SELECT node.raw_json -> '$.properties', 1, -session.layer_depth, 2,
           session.session_ordinal, node.rowid
      FROM runtime_layer_sessions AS session
      JOIN runtime_nodes AS node ON node.session_id=session.session_id
     WHERE json_extract(node.raw_json, '$.id')=?2
)
SELECT properties_json
  FROM property_candidates
 ORDER BY overlay_rank, layer_rank, source_order, collection_order, item_order
 LIMIT 1
"#
    );
    let raw = connection
        .query_row(sql, params![snapshot_id, node_id], |row| {
            row.get::<_, Option<String>>(0)
        })
        .optional()?
        .flatten();
    raw.map(|raw| {
        serde_json::from_str(&raw)
            .with_context(|| format!("completed snapshot node {node_id} has invalid properties"))
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use depgraph_protocol::{
        DependencySite, GraphEdge, build_edge_stable_id, build_site_stable_id,
        validate_build_ndjson,
    };
    use schema::{
        validate_runtime_import_operation_ownership_schema_and_rows,
        validate_scan_operation_staging_schema_and_rows, validate_store_foreign_keys,
    };
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const RUST_SEMANTIC_GOLDEN: &str = include_str!(
        "../../depgraph-protocol/tests/fixtures/protocol-v1.rust-semantic.golden.ndjson"
    );

    #[derive(Debug, Eq, PartialEq)]
    struct StoreSemanticSnapshot {
        version: i64,
        schema: Vec<(String, String, String, Option<String>)>,
        rows: Vec<(String, Vec<Vec<String>>)>,
    }

    fn store_semantic_snapshot(path: &Path) -> Result<StoreSemanticSnapshot> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let version = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let schema = connection
            .prepare(
                "SELECT type, name, tbl_name, sql FROM sqlite_schema
                 ORDER BY type, name, tbl_name",
            )?
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let table_names = connection
            .prepare(
                "SELECT name FROM sqlite_schema
                  WHERE type='table' AND name NOT LIKE 'sqlite_%'
                  ORDER BY name",
            )?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut tables = Vec::with_capacity(table_names.len());
        for table_name in table_names {
            let escaped = table_name.replace('"', "\"\"");
            let mut statement = connection.prepare(&format!("SELECT * FROM \"{escaped}\""))?;
            let column_count = statement.column_count();
            let mut query = statement.query([])?;
            let mut rows = Vec::new();
            while let Some(row) = query.next()? {
                let mut encoded = Vec::with_capacity(column_count);
                for column in 0..column_count {
                    use rusqlite::types::ValueRef;
                    let value = match row.get_ref(column)? {
                        ValueRef::Null => "null".to_owned(),
                        ValueRef::Integer(value) => format!("integer:{value}"),
                        ValueRef::Real(value) => format!("real:{:016x}", value.to_bits()),
                        ValueRef::Text(value) => format!("text:{}", encode_hex(value)),
                        ValueRef::Blob(value) => format!("blob:{}", encode_hex(value)),
                    };
                    encoded.push(value);
                }
                rows.push(encoded);
            }
            rows.sort();
            tables.push((table_name, rows));
        }
        Ok(StoreSemanticSnapshot {
            version,
            schema,
            rows: tables,
        })
    }

    fn encode_hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;

        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
        }
        encoded
    }

    fn common(event: &str, seq: u64) -> Value {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": "scan-1",
            "adapter": "fixture",
            "adapter_version": "0.1.0",
            "seq": seq
        })
    }

    fn empty_scan_events(scan_id: &str) -> [Value; 2] {
        [
            json!({
                "event": "scan_started",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "fixture",
                "adapter_version": "0.1.0",
                "seq": 1,
                "root": "/fixture",
                "project_code_executed": false,
                "safe_mode": true
            }),
            json!({
                "event": "scan_completed",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "fixture",
                "adapter_version": "0.1.0",
                "seq": 2,
                "coverage": {
                    "profiles": 0,
                    "files_discovered": 0,
                    "files_analyzed": 0,
                    "files_skipped": 0,
                    "dependency_sites": 0,
                    "resolved": 0,
                    "candidates": 0,
                    "external": 0,
                    "unresolved": 0,
                    "unsupported_syntax": 0,
                    "project_code_executed": false,
                    "completeness": ["syntax-complete"],
                    "reasons": []
                }
            }),
        ]
    }

    fn assert_node_page_matches_snapshot(
        store: &mut Store,
        snapshot_id: &str,
        snapshot: &GraphSnapshot,
    ) -> Result<()> {
        let expected = snapshot
            .nodes
            .iter()
            .map(|node| NodeSummaryRecord {
                id: node.id.clone(),
                kind: node.kind.clone(),
                locator: node.locator.clone(),
                display_name: node.display_name.clone(),
            })
            .collect::<Vec<_>>();
        let page = store.find_completed_snapshot_nodes_page(
            snapshot_id,
            "",
            NodeTextMatch::Contains,
            &[],
            0,
            expected.len().max(1),
            || false,
        )?;
        assert_eq!(page.total_items, expected.len() as u64);
        assert_eq!(page.items, expected);
        for node in &snapshot.nodes {
            assert_eq!(
                store.find_completed_snapshot_node(snapshot_id, &node.id, || false)?,
                Some(node.clone()),
                "{}",
                node.id
            );
        }
        assert_eq!(
            store.find_completed_snapshot_node(snapshot_id, "node:missing", || false)?,
            None
        );
        Ok(())
    }

    #[test]
    fn read_only_open_never_creates_a_missing_store() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.db");
        let error = Store::open_read_only(&path).err().expect("missing store");
        assert!(error.to_string().contains("read-only"));
        assert!(!path.exists());
    }

    #[test]
    fn health_provenance_binding_is_immutable_complete_and_staging_only() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let policy = format!("policy-config:sha256:{}", "a".repeat(64));
        let provenance = ScanHealthProvenance {
            policy_config_digest: policy.clone(),
            analyzer_version: "1.0.1".to_owned(),
            finding_contract_version: "depgraph-health-finding-v1".to_owned(),
        };
        store.start_scan("provenance-bind", Path::new("/fixture"), false)?;
        store.bind_scan_health_provenance("provenance-bind", &provenance)?;
        // Retrying the same bind is intentionally idempotent.
        store.bind_scan_health_provenance("provenance-bind", &provenance)?;
        let record = store.scan("provenance-bind")?.context("bound scan")?;
        assert_eq!(
            record.health_policy_config_digest.as_deref(),
            Some(policy.as_str())
        );
        assert_eq!(record.health_analyzer_version.as_deref(), Some("1.0.1"));
        assert_eq!(
            record.health_finding_contract_version.as_deref(),
            Some("depgraph-health-finding-v1")
        );

        let different = ScanHealthProvenance {
            policy_config_digest: format!("policy-config:sha256:{}", "b".repeat(64)),
            ..provenance.clone()
        };
        let error = store
            .bind_scan_health_provenance("provenance-bind", &different)
            .expect_err("a staging scan cannot be rebound to a different tuple");
        assert!(error.to_string().contains("different tuple"));

        store.start_scan("provenance-terminal", Path::new("/fixture"), false)?;
        store.finish_scan("provenance-terminal", "failed", Some("fixture"), false)?;
        let error = store
            .bind_scan_health_provenance("provenance-terminal", &provenance)
            .expect_err("terminal scans cannot receive provenance");
        assert!(error.to_string().contains("only be bound while scan"));

        store.start_scan("provenance-partial", Path::new("/fixture"), false)?;
        store.connection.execute(
            "UPDATE scans SET health_policy_config_digest=?2 WHERE id=?1",
            params!["provenance-partial", provenance.policy_config_digest],
        )?;
        let error = store
            .bind_scan_health_provenance("provenance-partial", &provenance)
            .expect_err("partial tuples must fail closed");
        assert!(error.to_string().contains("partial") || error.to_string().contains("different"));
        Ok(())
    }

    #[test]
    fn health_provenance_is_authenticated_by_completed_snapshot_seal() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let scan_id = stage_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            Some("fixture-revision"),
        )?;
        let provenance = ScanHealthProvenance {
            policy_config_digest: format!("policy-config:sha256:{}", "c".repeat(64)),
            analyzer_version: "1.0.1".to_owned(),
            finding_contract_version: "depgraph-health-finding-v1".to_owned(),
        };
        store.bind_scan_health_provenance(&scan_id, &provenance)?;
        store.finish_scan(&scan_id, "completed", None, true)?;
        let snapshot_id = store.current_snapshot_id()?.context("snapshot")?;
        store
            .completed_snapshot_details(&snapshot_id)
            .expect("v2 seal accepts the bound provenance");

        store.connection.execute(
            "UPDATE scans
                SET health_policy_config_digest=?2,
                    health_analyzer_version=?3,
                    health_finding_contract_version=?4
              WHERE id=?1",
            params![
                scan_id,
                format!("policy-config:sha256:{}", "d".repeat(64)),
                "1.0.1",
                "depgraph-health-finding-v1"
            ],
        )?;
        let error = store
            .completed_snapshot_details(&snapshot_id)
            .expect_err("provenance tampering must invalidate the storage seal");
        assert!(error.to_string().contains("storage seal mismatch"));
        Ok(())
    }

    #[cfg(unix)]
    fn issue_599_completed_store(path: &Path) -> Result<String> {
        let mut store = Store::open(path)?;
        let scan_id = stage_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            Some("fixture-revision"),
        )?;
        store.finish_scan(&scan_id, "completed", None, true)?;
        store.current_snapshot_id()?.context("snapshot")
    }

    #[cfg(unix)]
    #[test]
    fn issue_599_read_cache_reuses_unchanged_store_reads_and_rechecks_after_a_change() -> Result<()>
    {
        let _serial = read_cache::TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("graph.db");
        let snapshot_id = issue_599_completed_store(&path)?;
        let writer = Store::open(&path)?;

        read_cache::set_read_cache_enabled_for_test(false);
        let uncached = Store::open_read_only(&path)?;
        let expected_details = uncached.completed_snapshot_details(&snapshot_id)?;
        let expected_snapshot = uncached.load_completed_snapshot(&snapshot_id)?;
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts::default(),
            "the cache stays off unless the process enables it"
        );

        read_cache::set_read_cache_enabled_for_test(true);
        // Every request opens its own read-only handle, as the MCP server does.
        for _ in 0..3 {
            let reader = Store::open_read_only(&path)?;
            assert_eq!(
                reader.completed_snapshot_details(&snapshot_id)?,
                expected_details
            );
            assert_eq!(
                reader.load_completed_snapshot(&snapshot_id)?,
                expected_snapshot
            );
            assert_eq!(
                *reader.load_completed_snapshot_shared(&snapshot_id)?,
                expected_snapshot
            );
        }
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts {
                seal_hits: 2,
                snapshot_hits: 8,
                snapshot_loads: 1,
            },
            "three requests hash the seal once and reconstruct the snapshot once"
        );

        // A read transaction pinned by `interruptible_read` reuses them too.
        let mut reader = Store::open_read_only(&path)?;
        let details = reader.interruptible_read(
            || false,
            |store| store.completed_snapshot_details(&snapshot_id),
        )?;
        assert_eq!(details, expected_details);
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts {
                seal_hits: 1,
                snapshot_hits: 1,
                snapshot_loads: 0,
            }
        );
        // Any other open transaction may read a state older than the files
        // show now, so it never relies on the cache.
        reader.connection.execute_batch("BEGIN DEFERRED")?;
        assert_eq!(
            reader.completed_snapshot_details(&snapshot_id)?,
            expected_details
        );
        reader.connection.execute_batch("COMMIT")?;
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts::default()
        );

        // A writable handle never reuses a verified seal: it may hold
        // uncommitted changes that the store files do not show yet.
        writer.completed_snapshot_details(&snapshot_id)?;
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts::default()
        );

        // Any committed change to the store invalidates both kinds of reuse,
        // so tampering with a sealed row is still detected on the next read.
        writer.connection.execute(
            "UPDATE nodes SET display_name=display_name || '-tampered'
              WHERE rowid=(SELECT MIN(rowid) FROM nodes)",
            [],
        )?;
        let reader = Store::open_read_only(&path)?;
        let error = reader
            .completed_snapshot_details(&snapshot_id)
            .expect_err("a tampered row must fail the storage seal after a cached verification");
        assert!(
            error.to_string().contains("storage seal mismatch"),
            "{error:#}"
        );
        let reloaded = reader.load_completed_snapshot(&snapshot_id)?;
        assert_ne!(
            reloaded, expected_snapshot,
            "the change is visible, not the cached copy"
        );
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts {
                seal_hits: 0,
                snapshot_hits: 0,
                snapshot_loads: 1,
            }
        );
        read_cache::set_read_cache_enabled_for_test(false);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn issue_599_listing_another_snapshot_keeps_the_current_reconstruction() -> Result<()> {
        let _serial = read_cache::TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("graph.db");
        let older_id = {
            let mut store = Store::open(&path)?;
            stage_protocol_fixture_with_scan_id(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
                "scan-older",
                Some("older-revision"),
            )?;
            store.finish_scan("scan-older", "completed", None, true)?;
            store.current_snapshot_id()?.context("older snapshot")?
        };
        let current_id = issue_599_completed_store(&path)?;
        assert_ne!(older_id, current_id);
        read_cache::set_read_cache_enabled_for_test(false);
        let expected_older = Store::open_read_only(&path)?.completed_snapshot_details(&older_id)?;

        read_cache::set_read_cache_enabled_for_test(true);
        Store::open_read_only(&path)?.completed_snapshot_details(&current_id)?;
        assert_eq!(
            Store::open_read_only(&path)?.completed_snapshot_details(&older_id)?,
            expected_older
        );
        Store::open_read_only(&path)?.load_completed_snapshot_shared(&current_id)?;
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts {
                seal_hits: 0,
                snapshot_hits: 1,
                snapshot_loads: 1,
            },
            "reading the older snapshot's coverage neither evicts nor replaces the current one"
        );
        read_cache::set_read_cache_enabled_for_test(false);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn issue_599_read_cache_never_records_a_read_of_a_file_renamed_away() -> Result<()> {
        let _serial = read_cache::TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("graph.db");
        let replacement = temporary.path().join("replacement.db");
        let snapshot_id = issue_599_completed_store(&path)?;
        assert_eq!(issue_599_completed_store(&replacement)?, snapshot_id);
        // The replacement carries the same snapshot and stored seal, but one of
        // its sealed rows was changed afterwards.
        {
            let writer = Store::open(&replacement)?;
            writer.connection.execute(
                "UPDATE nodes SET display_name=display_name || '-tampered'
                  WHERE rowid=(SELECT MIN(rowid) FROM nodes)",
                [],
            )?;
        }
        for sidecar in ["-wal", "-shm", "-journal"] {
            let mut name = replacement.as_os_str().to_owned();
            name.push(sidecar);
            assert!(!Path::new(&name).exists(), "{sidecar} left behind");
        }

        read_cache::set_read_cache_enabled_for_test(true);
        let renamed_away = Store::open_read_only(&path)?;
        std::fs::rename(&replacement, &path)?;
        // This handle still reads the original, intact file, but the path now
        // names the replacement, so it bypasses the cache entirely.
        renamed_away.completed_snapshot_details(&snapshot_id)?;
        renamed_away.load_completed_snapshot(&snapshot_id)?;
        assert_eq!(
            read_cache::take_read_cache_counts_for_test(),
            read_cache::ReadCacheCounts::default()
        );
        let error = Store::open_read_only(&path)?
            .completed_snapshot_details(&snapshot_id)
            .expect_err("the replacement must fail its storage seal");
        assert!(
            error.to_string().contains("storage seal mismatch"),
            "{error:#}"
        );
        read_cache::set_read_cache_enabled_for_test(false);
        Ok(())
    }

    #[test]
    fn fresh_store_migrates_from_zero_to_schema18_with_v2_seals() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("fresh-v18.db");
        let store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        for column in [
            "health_policy_config_digest",
            "health_analyzer_version",
            "health_finding_contract_version",
        ] {
            assert!(table_has_column(&store.connection, "scans", column)?);
        }
        let seal_versions = store.connection.query_row(
            "SELECT GROUP_CONCAT(DISTINCT seal_version)\
                   FROM completed_snapshot_seals",
            [],
            |row| row.get::<_, Option<String>>(0),
        )?;
        assert_eq!(seal_versions, None);
        let seal_schema: String = store.connection.query_row(
            "SELECT sql FROM sqlite_master
               WHERE type='table' AND name='completed_snapshot_seals'",
            [],
            |row| row.get(0),
        )?;
        assert!(seal_schema.contains("seal_version = 3"));
        Ok(())
    }

    fn operation_scan_attempt_id(operation_id: &str, nonce: char) -> String {
        let owner_digest = Sha256::digest(operation_id.as_bytes());
        format!(
            "scan-attempt:{owner_digest:x}:{}",
            nonce.to_string().repeat(32)
        )
    }

    #[test]
    fn operation_scan_cancellation_retains_idempotent_proof_until_acknowledged() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let operation_id = "op_00000000000000000000000000000001";
        let scan_id = operation_scan_attempt_id(operation_id, '1');
        let identity = ScanOperationStagingIdentity {
            operation_id,
            repository_binding_digest: &[2; 32],
            configuration_digest: &[3; 32],
            cache_enabled: false,
        };
        store.start_scan_for_operation(
            &scan_id,
            Path::new("/fixture"),
            false,
            Some("revision"),
            &identity,
        )?;

        store.cancel_scan_for_operation(operation_id)?;
        store.cancel_scan_for_operation(operation_id)?;
        assert_eq!(store.scan(&scan_id)?.unwrap().status, "cancelled");
        let pending = store.pending_cancelled_scan_operations()?;
        assert_eq!(pending.operation_ids(), [operation_id]);
        assert!(!pending.more_work());
        assert_eq!(
            store.connection.query_row(
                "SELECT scan_id FROM scan_operation_staging WHERE operation_id=?1",
                [operation_id],
                |row| row.get::<_, String>(0),
            )?,
            scan_id
        );

        assert!(store.finalize_cancelled_scan_for_operation(operation_id)?);
        assert!(!store.finalize_cancelled_scan_for_operation(operation_id)?);
        assert!(
            store
                .pending_cancelled_scan_operations()?
                .operation_ids()
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn cancelled_scan_reconciliation_is_stably_bounded_across_multiple_pages() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let query_plan = store
            .connection
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT substr(CAST(owner.operation_id AS BLOB), 1, 513)
                   FROM scan_operation_staging AS owner
                        INDEXED BY scan_operation_staging_pending_cancelled
                   JOIN scans AS scan ON scan.id=owner.scan_id
                  WHERE scan.status='cancelled'
                    AND (?1 IS NULL OR owner.operation_id COLLATE BINARY > ?1)
                  ORDER BY owner.operation_id COLLATE BINARY
                  LIMIT ?2",
            )?
            .query_map(params![Option::<String>::None, 65_i64], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(
            query_plan
                .iter()
                .any(|detail| { detail.contains("scan_operation_staging_pending_cancelled") }),
            "unexpected cancellation query plan: {query_plan:?}"
        );
        assert!(
            !query_plan
                .iter()
                .any(|detail| detail.contains("TEMP B-TREE"))
        );
        let total = MAX_PENDING_CANCELLED_SCAN_OPERATIONS + 5;
        for index in 0..total {
            let operation_id = format!("op_{index:032x}");
            let owner_digest = Sha256::digest(operation_id.as_bytes());
            let scan_id = format!("scan-attempt:{owner_digest:x}:{index:032x}");
            store.start_scan_for_operation(
                &scan_id,
                Path::new("/fixture"),
                false,
                None,
                &ScanOperationStagingIdentity {
                    operation_id: &operation_id,
                    repository_binding_digest: &[9; 32],
                    configuration_digest: &[10; 32],
                    cache_enabled: false,
                },
            )?;
            store.cancel_scan_for_operation(&operation_id)?;
        }

        let first = store.pending_cancelled_scan_operations()?;
        assert_eq!(
            first.operation_ids().len(),
            MAX_PENDING_CANCELLED_SCAN_OPERATIONS
        );
        assert!(first.more_work());
        let next_after = first
            .next_after_operation_id()
            .context("full reconciliation page cursor")?
            .to_owned();
        let second = store.pending_cancelled_scan_operations_after(Some(&next_after))?;
        assert_eq!(second.operation_ids().len(), 5);
        assert!(!second.more_work());
        for operation_id in first.into_operation_ids() {
            assert!(store.finalize_cancelled_scan_for_operation(&operation_id)?);
        }
        for operation_id in second.into_operation_ids() {
            assert!(store.finalize_cancelled_scan_for_operation(&operation_id)?);
        }
        assert!(
            store
                .pending_cancelled_scan_operations()?
                .operation_ids()
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn cancelled_scan_reconciliation_rejects_oversized_corrupt_ids_at_a_fixed_bound() -> Result<()>
    {
        let mut store = Store::open_in_memory()?;
        let operation_id = "op_00000000000000000000000000000004";
        let scan_id = operation_scan_attempt_id(operation_id, '5');
        store.start_scan_for_operation(
            &scan_id,
            Path::new("/fixture"),
            false,
            None,
            &ScanOperationStagingIdentity {
                operation_id,
                repository_binding_digest: &[11; 32],
                configuration_digest: &[12; 32],
                cache_enabled: false,
            },
        )?;
        store.cancel_scan_for_operation(operation_id)?;
        store
            .connection
            .execute_batch("PRAGMA ignore_check_constraints=ON")?;
        store.connection.execute(
            "UPDATE scan_operation_staging SET operation_id=?1 WHERE operation_id=?2",
            params!["x".repeat(4096), operation_id],
        )?;

        let error = store
            .pending_cancelled_scan_operations()
            .expect_err("oversized cancellation proof must fail closed");
        assert!(error.to_string().contains("exceeds its storage bound"));
        Ok(())
    }

    #[test]
    fn p1a_reserved_legacy_scan_sentinel_cannot_be_attached_as_operation_owner() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let operation_id = format!("{LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX}forged-owner");
        let scan_id = operation_scan_attempt_id(&operation_id, 'a');
        let identity = ScanOperationStagingIdentity {
            operation_id: &operation_id,
            repository_binding_digest: &[6; 32],
            configuration_digest: &[7; 32],
            cache_enabled: false,
        };

        let error = store
            .start_scan_for_operation(&scan_id, Path::new("/fixture"), false, None, &identity)
            .expect_err("reserved migration sentinel must not become an operation owner");
        assert!(error.to_string().contains("identity is invalid"));
        assert!(store.scan(&scan_id)?.is_none());
        assert_eq!(
            store.connection.query_row(
                "SELECT COUNT(*) FROM scan_operation_staging WHERE operation_id=?1",
                [&operation_id],
                |row| row.get::<_, u64>(0),
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn reclaimed_operation_replaces_only_its_canonically_bound_scan_attempt() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let operation_id = "op_00000000000000000000000000000002";
        let first_scan_id = operation_scan_attempt_id(operation_id, '2');
        let second_scan_id = operation_scan_attempt_id(operation_id, '3');
        let identity = ScanOperationStagingIdentity {
            operation_id,
            repository_binding_digest: &[4; 32],
            configuration_digest: &[5; 32],
            cache_enabled: true,
        };
        store.start_scan_for_operation(
            &first_scan_id,
            Path::new("/fixture"),
            true,
            Some("revision"),
            &identity,
        )?;
        store.start_scan_for_operation(
            &second_scan_id,
            Path::new("/fixture"),
            true,
            Some("revision"),
            &identity,
        )?;
        assert_eq!(store.scan(&first_scan_id)?.unwrap().status, "cancelled");
        assert_eq!(store.scan(&second_scan_id)?.unwrap().status, "staging");
        assert_eq!(
            store.connection.query_row(
                "SELECT scan_id FROM scan_operation_staging WHERE operation_id=?1",
                [operation_id],
                |row| row.get::<_, String>(0),
            )?,
            second_scan_id
        );

        store.start_scan("foreign-scan", Path::new("/fixture"), true)?;
        store.connection.execute(
            "UPDATE scan_operation_staging SET scan_id='foreign-scan'
              WHERE operation_id=?1",
            [operation_id],
        )?;
        let error = store
            .cancel_scan_for_operation(operation_id)
            .unwrap_err()
            .to_string();
        assert!(error.contains("ownership is inconsistent"));
        assert_eq!(store.scan("foreign-scan")?.unwrap().status, "staging");
        assert_eq!(store.scan(&second_scan_id)?.unwrap().status, "staging");
        Ok(())
    }

    #[test]
    fn scan_completion_recovery_finishes_without_replacing_a_later_current_snapshot() -> Result<()>
    {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let base_snapshot_id = store.current_snapshot_id()?.context("base snapshot")?;

        let operation_id = "op_00000000000000000000000000000003";
        let scan_id = operation_scan_attempt_id(operation_id, '4');
        let repository_binding_digest = [6; 32];
        let configuration_digest = [7; 32];
        let result_digest = [8; 32];
        let identity = ScanOperationStagingIdentity {
            operation_id,
            repository_binding_digest: &repository_binding_digest,
            configuration_digest: &configuration_digest,
            cache_enabled: false,
        };
        store.start_scan_for_operation(
            &scan_id,
            Path::new("/fixture"),
            false,
            Some("older-revision"),
            &identity,
        )?;
        for event in empty_scan_events(&scan_id) {
            store.ingest_event(&event)?;
        }
        let validation = store.validate_scan_for_completion(&scan_id)?;
        let older_snapshot_id = store.prospective_scan_snapshot_id(&scan_id)?;
        store.seal_scan_operation_staging(operation_id, &validation, &older_snapshot_id)?;
        store.bind_scan_operation_result(operation_id, &result_digest)?;

        let later_scan_id = "later-current-scan";
        store.start_scan_with_revision(
            later_scan_id,
            Path::new("/fixture"),
            false,
            Some("later-revision"),
        )?;
        for event in empty_scan_events(later_scan_id) {
            store.ingest_event(&event)?;
        }
        store.finish_scan(later_scan_id, "completed", None, true)?;
        let later_snapshot_id = store.current_snapshot_id()?.context("later snapshot")?;
        assert_ne!(later_snapshot_id, base_snapshot_id);
        assert_ne!(later_snapshot_id, older_snapshot_id);

        store.recover_scan_completion_for_operation(&ScanCompletionRecoveryIdentity {
            operation_id,
            scan_id: &scan_id,
            repository_root: Path::new("/fixture"),
            repository_binding_digest: &repository_binding_digest,
            strict: false,
            cache_enabled: false,
            snapshot_id: &older_snapshot_id,
            result_digest: &result_digest,
        })?;

        assert_eq!(store.scan(&scan_id)?.unwrap().status, "completed");
        assert_eq!(
            store.snapshot_id_for_source("scan", &scan_id)?.as_deref(),
            Some(older_snapshot_id.as_str())
        );
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(later_snapshot_id.as_str())
        );
        Ok(())
    }

    #[test]
    fn bounded_node_page_can_be_cancelled_during_sql_traversal() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("cancelled-read", Path::new("/tmp/project"), false)?;
        for event in [
            json!({
                "event": "scan_started",
                "protocol_version": "1.0",
                "scan_id": "cancelled-read",
                "adapter": "fixture",
                "adapter_version": "0.1.0",
                "seq": 1,
                "root": "/tmp/project",
                "project_code_executed": false,
                "safe_mode": true
            }),
            json!({
                "event": "scan_completed",
                "protocol_version": "1.0",
                "scan_id": "cancelled-read",
                "adapter": "fixture",
                "adapter_version": "0.1.0",
                "seq": 2,
                "coverage": {
                    "profiles": 0,
                    "files_discovered": 0,
                    "files_analyzed": 0,
                    "files_skipped": 0,
                    "dependency_sites": 0,
                    "resolved": 0,
                    "candidates": 0,
                    "external": 0,
                    "unresolved": 0,
                    "unsupported_syntax": 0,
                    "project_code_executed": false,
                    "completeness": ["syntax-complete"],
                    "reasons": []
                }
            }),
        ] {
            store.ingest_event(&event)?;
        }
        let tx = store.connection.transaction()?;
        for index in 0..10_000 {
            let id = format!("node:cancel:{index:05}");
            let locator = format!("repo://src/{index:05}.rs");
            let display_name = format!("cancel::{index:05}");
            let raw = json!({
                "id": id,
                "kind": "module",
                "locator": locator,
                "display_name": display_name,
                "properties": {}
            });
            tx.execute(
                "INSERT INTO nodes(scan_id, id, kind, locator, display_name, properties_json, raw_json)
                 VALUES ('cancelled-read', ?1, 'module', ?2, ?3, '{}', ?4)",
                params![id, locator, display_name, raw.to_string()],
            )?;
        }
        tx.commit()?;
        store.finish_scan("cancelled-read", "completed", None, true)?;
        let snapshot_id = store.current_snapshot_id()?.unwrap();
        let checks = Arc::new(AtomicUsize::new(0));

        let error = store
            .find_completed_snapshot_nodes_page(
                &snapshot_id,
                "cancel",
                NodeTextMatch::Contains,
                &[],
                0,
                10,
                {
                    let checks = Arc::clone(&checks);
                    move || checks.fetch_add(1, Ordering::AcqRel) >= 1
                },
            )
            .expect_err("the in-progress traversal must be interrupted");

        assert!(checks.load(Ordering::Acquire) >= 2);
        assert!(error.to_string().contains("cancel"));
        Ok(())
    }

    #[test]
    fn incomplete_scan_is_not_promoted() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        store.finish_scan("scan-1", "failed", Some("worker crashed"), false)?;
        assert_eq!(store.latest_attempt_id()?.as_deref(), Some("scan-1"));
        assert_eq!(store.latest_successful_id()?, None);
        assert_eq!(store.current_snapshot_id()?, None);
        assert_eq!(store.snapshot_id_for_source("scan", "scan-1")?, None);
        Ok(())
    }

    #[test]
    fn validated_completion_rejects_an_intervening_scan_mutation() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let scan_id = stage_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            Some("fixture-revision"),
        )?;
        let validation = store.validate_scan_for_completion(&scan_id)?;
        let summary = store.load_validated_scan_summary(&validation)?;
        let snapshot = store.load_snapshot(&scan_id)?;
        assert_eq!(summary.coverage, snapshot.coverage);
        assert_eq!(summary.diagnostics, snapshot.diagnostics);
        store.save_adapter_log(&scan_id, "late-adapter", "late mutation", false)?;

        let error = store
            .load_validated_scan_summary(&validation)
            .expect_err("mutation after validation must invalidate the summary token");
        assert!(
            error
                .to_string()
                .contains("changed after completion validation")
        );
        let error = store
            .finish_validated_scan(validation, true)
            .expect_err("mutation after validation must prevent promotion");
        assert!(error.to_string().contains("changed concurrently"));
        assert_eq!(
            store.scan(&scan_id)?.map(|scan| scan.status),
            Some("staging".into())
        );
        assert_eq!(store.current_snapshot_id()?, None);
        Ok(())
    }

    #[test]
    fn validated_completion_token_populates_both_scan_cache_layers() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let scan_id = stage_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            Some("fixture-revision"),
        )?;
        let validation = store.validate_scan_for_completion(&scan_id)?;
        let completed = store.finish_validated_scan(validation, true)?;
        let syntax = CacheKey::new(
            CacheLayer::Syntax,
            BTreeMap::from([("input".into(), "syntax".into())]),
        );
        let semantic = CacheKey::new(
            CacheLayer::Semantic,
            BTreeMap::from([
                ("input".into(), "semantic".into()),
                ("syntax_key".into(), syntax.key.clone()),
            ]),
        );

        let results =
            store.store_completed_scan_snapshot_caches(&syntax, Some(&semantic), &completed)?;
        assert!(results.iter().all(|result| result.outcome == "stored"));
        assert_eq!(
            store.cache_entry_counts()?,
            CacheEntryCounts {
                syntax: 1,
                semantic: 1,
                build: 0,
                compiler_precise: 0,
            }
        );
        Ok(())
    }

    #[test]
    fn doctor_summary_is_bounded_and_never_reads_diagnostic_payloads() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        for ordinal in 0..70_i64 {
            store.connection.execute(
                "INSERT INTO diagnostics(
                     scan_id, ordinal, id, severity, code, message, path, adapter, raw_json
                 ) VALUES (?1, ?2, ?3, 'warning', ?4, ?5, ?6, 'fixture', ?7)",
                params![
                    "scan-1",
                    ordinal,
                    format!("diagnostic:{ordinal}"),
                    format!("CODE_{ordinal:02}"),
                    format!("representative {ordinal}"),
                    format!("src/{ordinal}.rs"),
                    "not-json-and-must-never-be-read secret-value"
                ],
            )?;
        }

        let summary = store.scan_attempt_summary("scan-1")?;
        assert_eq!(summary.diagnostics.total, 70);
        assert_eq!(summary.diagnostics.groups.len(), 64);
        assert_eq!(summary.diagnostics.omitted_groups, 6);
        assert_eq!(summary.diagnostics.omitted_diagnostics, 6);
        assert_eq!(summary.diagnostics.samples.len(), 5);
        assert!(!serde_json::to_string(&summary)?.contains("not-json-and-must-never-be-read"));
        assert!(store.load_snapshot("scan-1").is_err());
        Ok(())
    }

    #[test]
    fn event_stream_ingestion_is_one_transaction() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("stream-scan", Path::new("/fixture"), false)?;
        let mutations = |store: &Store| -> Result<i64> {
            Ok(store.connection.query_row(
                "SELECT mutation_count FROM scans WHERE id='stream-scan'",
                [],
                |row| row.get(0),
            )?)
        };
        let before = mutations(&store)?;
        store.ingest_event_stream(std::iter::empty())?;
        assert_eq!(mutations(&store)?, before);

        let mut node = common("node_upsert", 1);
        node["scan_id"] = json!("stream-scan");
        node["node"] = json!({
            "id":"file:streamed","kind":"file","locator":"file://streamed.rs","properties":{}
        });
        // A failed item rolls back the events the stream already wrote.
        assert!(
            store
                .ingest_event_stream([
                    Ok(Cow::Borrowed(&node)),
                    Err(anyhow::anyhow!("event could not be decoded")),
                ])
                .is_err()
        );
        assert!(
            store
                .load_scan_node_payload("stream-scan", "file:streamed")?
                .is_none()
        );
        assert_eq!(mutations(&store)?, before);

        store.ingest_event_stream([Ok(Cow::Owned(node.clone()))])?;
        assert!(
            store
                .load_scan_node_payload("stream-scan", "file:streamed")?
                .is_some()
        );
        assert_eq!(mutations(&store)?, before + 1);
        Ok(())
    }

    #[test]
    fn failed_scan_retains_the_previous_completed_snapshot() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let completed_id = store.current_snapshot_id()?.context("current snapshot")?;
        let completed = store.load_completed_snapshot(&completed_id)?;

        store.start_scan("failed-scan", Path::new("/fixture"), false)?;
        let mut diagnostic = common("diagnostic", 1);
        diagnostic["scan_id"] = json!("failed-scan");
        diagnostic["diagnostic"] = json!({
            "id":"diagnostic:failed-scan","severity":"error",
            "code":"fixture-failure","message":"worker crashed"
        });
        store.ingest_event(&diagnostic)?;
        store.finish_scan("failed-scan", "failed", Some("worker crashed"), false)?;

        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(completed_id.as_str())
        );
        assert_eq!(store.load_completed_snapshot(&completed_id)?, completed);
        assert_eq!(store.snapshot_id_for_source("scan", "failed-scan")?, None);
        assert_eq!(store.latest_attempt_id()?.as_deref(), Some("failed-scan"));
        assert_eq!(
            store.latest_successful_id()?.as_deref(),
            Some("scan-golden")
        );
        Ok(())
    }

    #[test]
    fn completed_topology_matches_the_full_scan_snapshot() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let snapshot_id = store.current_snapshot_id()?.context("current snapshot")?;
        let snapshot = store.load_completed_snapshot(&snapshot_id)?;
        let topology = store.load_completed_topology(&snapshot_id)?;

        assert_eq!(
            topology.nodes,
            snapshot
                .nodes
                .into_iter()
                .map(|node| GraphTopologyNode {
                    id: node.id,
                    kind: node.kind,
                })
                .collect::<Vec<_>>()
        );
        assert_eq!(
            topology.edges,
            snapshot
                .edges
                .into_iter()
                .map(|edge| GraphTopologyEdge {
                    source: edge.source,
                    target: edge.target,
                })
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn new_stores_use_the_large_graph_page_size() -> Result<()> {
        let store = Store::open_in_memory()?;
        let page_size: i64 = store
            .connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))?;
        assert_eq!(page_size, STORE_PAGE_SIZE_BYTES);
        let cache_size: i64 = store
            .connection
            .query_row("PRAGMA cache_size", [], |row| row.get(0))?;
        assert_eq!(cache_size, -STORE_CACHE_SIZE_KIB);
        let temp_store: i64 = store
            .connection
            .query_row("PRAGMA temp_store", [], |row| row.get(0))?;
        assert_eq!(temp_store, 2);
        Ok(())
    }

    #[test]
    fn daemon_recovery_cancels_staging_attempts_without_replacing_current_snapshot() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let current = store.current_snapshot_id()?.context("current snapshot")?;
        store.start_scan("interrupted-scan", Path::new("/fixture"), false)?;
        let audit = build_attempt_audit("interrupted-build");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;

        let recovered = store.recover_interrupted_attempts(Path::new("/fixture"))?;

        assert_eq!(recovered.scan_attempt_ids, ["interrupted-scan"]);
        assert_eq!(recovered.build_attempt_ids, ["interrupted-build"]);
        assert_eq!(store.scan("interrupted-scan")?.unwrap().status, "cancelled");
        assert_eq!(
            store.build_attempt("interrupted-build")?.unwrap().status,
            "cancelled"
        );
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current.as_str())
        );
        Ok(())
    }

    #[test]
    fn interrupted_promotion_rolls_back_attempt_and_snapshot_publication() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            Some("revision-rollback"),
        )?;
        store.connection.execute_batch(
            "CREATE TRIGGER reject_snapshot_source
             BEFORE INSERT ON snapshot_sources
             BEGIN SELECT RAISE(ABORT, 'simulated interruption'); END;",
        )?;

        let error = store
            .finish_scan("scan-golden", "completed", None, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("simulated interruption"));
        assert_eq!(store.scan("scan-golden")?.unwrap().status, "staging");
        assert_eq!(store.current_snapshot_id()?, None);
        let count: i64 =
            store
                .connection
                .query_row("SELECT COUNT(*) FROM completed_snapshots", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn snapshot_integrity_detects_persisted_graph_tampering() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let snapshot_id = store.current_snapshot_id()?.context("current snapshot")?;
        assert!(store.verify_snapshot_integrity(&snapshot_id)?.valid);

        store.connection.execute(
            r#"UPDATE nodes SET properties_json='{"tampered":true}'
              WHERE scan_id='scan-golden' AND id=(
                SELECT id FROM nodes WHERE scan_id='scan-golden' ORDER BY id LIMIT 1
              )"#,
            [],
        )?;
        let integrity = store.verify_snapshot_integrity(&snapshot_id)?;
        assert!(!integrity.valid);
        assert_eq!(integrity.reasons, ["content_digest_mismatch"]);
        assert_ne!(integrity.expected_id, integrity.observed_id);
        Ok(())
    }

    #[test]
    fn paged_node_projection_rejects_serde_invalid_completed_build_delta() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let base = store.load_snapshot("scan-golden")?;
        let audit = build_attempt_audit("build-invalid-delta");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-invalid-delta",
            false,
            "production",
            &canonical_effective_input_id(&base.profiles[0]),
        )))?;
        store.save_build_delta("build-invalid-delta", &protocol)?;
        store.finish_build_attempt("build-invalid-delta", "completed", None, true)?;
        let snapshot_id = store.current_snapshot_id()?.context("build snapshot")?;

        store.connection.execute(
            "UPDATE build_attempts
                SET delta_json=json_set(delta_json, '$.coverage.profiles', 'not-an-integer')
              WHERE id='build-invalid-delta'",
            [],
        )?;

        store
            .load_completed_snapshot(&snapshot_id)
            .expect_err("canonical build delta decoding must reject the corruption");
        store
            .find_completed_snapshot_nodes_page(
                &snapshot_id,
                "",
                NodeTextMatch::Contains,
                &[],
                0,
                10,
                || false,
            )
            .expect_err("paged projection must reject the same build delta corruption");
        let node_id = base.nodes[0].id.clone();
        store
            .find_completed_snapshot_node(&snapshot_id, &node_id, || false)
            .expect_err("single-node projection must reject the same build delta corruption");
        Ok(())
    }

    #[test]
    fn paged_node_projection_rejects_tampered_non_node_canonical_row() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let snapshot_id = store.current_snapshot_id()?.context("scan snapshot")?;
        store.connection.execute(
            "UPDATE evidence
                SET raw_json=json_set(raw_json, '$.properties.sealed_tamper', 1)
              WHERE scan_id='scan-golden'",
            [],
        )?;

        store.load_completed_snapshot(&snapshot_id)?;
        store
            .completed_snapshot_details(&snapshot_id)
            .expect_err("completed snapshot details must reject serde-valid non-node tampering");
        store
            .find_completed_snapshot_nodes_page(
                &snapshot_id,
                "",
                NodeTextMatch::Contains,
                &[],
                0,
                10,
                || false,
            )
            .expect_err("paged projection must reject non-node snapshot tampering");
        let node_id = store.load_snapshot("scan-golden")?.nodes[0].id.clone();
        store
            .find_completed_snapshot_node(&snapshot_id, &node_id, || false)
            .expect_err("single-node projection must reject non-node snapshot tampering");
        Ok(())
    }

    #[test]
    fn different_roots_with_identical_graph_revision_and_parent_are_not_aliases() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("shared.sqlite");
        let mut db = Store::open(&path)?;
        for id in ["alpha", "bravo"] {
            let root = temp.path().join(id);
            std::fs::create_dir(&root)?;
            db.start_scan_with_revision(id, &root, false, Some("same"))?;
            for event in empty_scan_events(id) {
                db.ingest_event(&event)?;
            }
        }
        db.finish_scan("alpha", "completed", None, true)?;
        let expected = db.prospective_scan_snapshot_id("bravo")?;
        db.finish_scan("bravo", "completed", None, true)?;
        let alpha = db
            .snapshot_id_for_source("scan", "alpha")?
            .context("alpha")?;
        let bravo = db
            .snapshot_id_for_source("scan", "bravo")?
            .context("bravo")?;
        assert_eq!(expected, bravo);
        assert_ne!(alpha, bravo);
        assert_eq!(db.current_snapshot_id()?, Some(alpha.clone()));
        let mut reader = Store::open_read_only(&path)?;
        reader.restrict_snapshot_reads_to_root(&temp.path().join("bravo").canonicalize()?)?;
        assert_eq!(
            reader.current_snapshot_id()?,
            None,
            "親が古い完了スキャンは昇格しない"
        );
        assert_eq!(
            reader.snapshot_id_for_scan_selection("bravo")?,
            Some(bravo.clone())
        );
        assert!(reader.completed_snapshot(&alpha)?.is_none());
        assert!(reader.verify_snapshot_integrity(&bravo)?.valid);
        db.create_snapshot_name("bravo", &bravo)?;
        db.start_scan("later", &temp.path().join("alpha"), false)?;
        for event in empty_scan_events("later") {
            db.ingest_event(&event)?;
        }
        db.finish_scan("later", "completed", None, true)?;
        db.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 0,
            ..Default::default()
        })?;
        assert!(db.completed_snapshot(&alpha)?.is_none());
        assert!(reader.verify_snapshot_integrity(&bravo)?.valid);
        assert_eq!(reader.current_snapshot_id()?, None);
        Ok(())
    }

    #[test]
    fn scoped_current_follows_promoted_history_and_hides_foreign_parents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("store.sqlite");
        let alpha = temp.path().join("alpha");
        let bravo = temp.path().join("bravo");
        std::fs::create_dir(&alpha)?;
        std::fs::create_dir(&bravo)?;
        let mut writer = Store::open(&path)?;
        for (id, root, promote) in [
            ("first", &alpha, true),
            ("second", &bravo, true),
            ("unpromoted", &alpha, false),
        ] {
            writer.start_scan_with_revision(id, root, false, Some(id))?;
            for event in empty_scan_events(id) {
                writer.ingest_event(&event)?;
            }
            writer.finish_scan(id, "completed", None, promote)?;
            let snapshot_id = writer
                .snapshot_id_for_scan_selection(id)?
                .context("完了したスキャン")?;
            writer.create_snapshot_name(id, &snapshot_id)?;
        }
        let first = writer
            .snapshot_id_for_name("first")?
            .context("alpha のスナップショット")?;
        let second = writer
            .snapshot_id_for_name("second")?
            .context("bravo のスナップショット")?;
        assert_eq!(
            writer.current_snapshot_id()?.as_deref(),
            Some(second.as_str())
        );
        assert_eq!(
            writer
                .completed_snapshot_details(&second)?
                .snapshot
                .parent_snapshot_id,
            Some(first.clone())
        );

        let mut reader = Store::open_read_only(&path)?;
        reader.restrict_snapshot_reads_to_root(&alpha.canonicalize()?)?;
        assert_eq!(reader.current_snapshot_id()?, Some(first.clone()));
        assert_eq!(reader.latest_successful_id()?.as_deref(), Some("first"));
        assert_eq!(reader.latest_attempt_id()?.as_deref(), Some("unpromoted"));
        assert_eq!(
            reader.first_completed_snapshot_id_for_source_revision("second")?,
            None
        );
        let page = reader.snapshot_names_page(1, 1, || false)?;
        assert_eq!(page.total_items, 2);
        assert_eq!(page.items[0].name, "unpromoted");
        writer
            .connection
            .execute_batch("DROP TABLE displaced_repository_currents")?;
        assert_eq!(reader.current_snapshot_id()?, Some(first));
        assert_eq!(reader.latest_successful_id()?.as_deref(), Some("first"));

        let mut reader = Store::open_read_only(&path)?;
        reader.restrict_snapshot_reads_to_root(&bravo.canonicalize()?)?;
        assert_eq!(
            reader
                .completed_snapshot(&second)?
                .context("bravo")?
                .parent_snapshot_id,
            None
        );
        assert_eq!(
            reader.current_incremental_base_for_root(&bravo)?,
            Some(second.clone())
        );
        assert_eq!(
            reader
                .completed_snapshot_details(&second)?
                .snapshot
                .parent_snapshot_id,
            None
        );
        Ok(())
    }

    #[test]
    fn scans_record_the_canonical_root_for_any_notation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        for name in ["alpha", "alpha-other", "bravo"] {
            std::fs::create_dir(base.join(name))?;
        }
        // Windows の `\\?\` 付きのパスは `..` を解釈しないため、元の表記から作る。
        let recorded = temp.path().join("bravo").join("..").join("alpha");
        let mut store = Store::open(temp.path().join("store.sqlite"))?;
        store.start_scan("alpha", &recorded, false)?;
        for event in empty_scan_events("alpha") {
            store.ingest_event(&event)?;
        }
        store.finish_scan("alpha", "completed", None, true)?;
        assert_eq!(
            store.scan("alpha")?.context("scan")?.root,
            base.join("alpha").to_str().context("UTF-8")?
        );
        let snapshot = store.current_snapshot_id()?.context("current")?;
        assert_eq!(
            store.current_incremental_base_for_root(&base.join("alpha"))?,
            Some(snapshot.clone())
        );
        assert_eq!(
            store.current_incremental_base_for_root(&base.join("bravo"))?,
            None
        );
        for (name, expected) in [
            ("alpha", Some(&snapshot)),
            ("alpha-other", None),
            ("bravo", None),
        ] {
            let mut reader = Store::open_read_only(temp.path().join("store.sqlite"))?;
            reader.restrict_snapshot_reads_to_root(&base.join(name))?;
            assert_eq!(reader.current_snapshot_id()?.as_ref(), expected, "{name}");
        }

        // 正規の表記で再スキャンしても、同じ root の切り替えとして退避しない。
        store.start_scan("rescan", &base.join("alpha"), false)?;
        for event in empty_scan_events("rescan") {
            store.ingest_event(&event)?;
        }
        store.finish_scan("rescan", "completed", None, true)?;
        assert_eq!(store.latest_successful_id()?.as_deref(), Some("rescan"));
        assert!(!table_exists(
            &store.connection,
            "displaced_repository_currents"
        )?);
        Ok(())
    }

    /// 記録したパスが後から別のディレクトリを指しても、履歴の所属は変わらない。
    #[cfg(unix)]
    #[test]
    fn recorded_roots_do_not_follow_symlinks_placed_after_the_scan() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let (alpha, bravo) = (base.join("alpha"), base.join("bravo"));
        std::fs::create_dir(&alpha)?;
        std::fs::create_dir_all(bravo.join("app"))?;
        let path = base.join("store.sqlite");
        let mut store = Store::open(&path)?;
        let scan = |store: &mut Store, id: &str, root: &Path| -> Result<String> {
            store.start_scan(id, root, false)?;
            for event in empty_scan_events(id) {
                store.ingest_event(&event)?;
            }
            store.finish_scan(id, "completed", None, true)?;
            store.current_snapshot_id()?.context("current")
        };
        let snapshot = scan(&mut store, "alpha", &alpha)?;
        assert_eq!(
            store.current_incremental_base_for_root(&alpha)?.as_ref(),
            Some(&snapshot)
        );

        std::fs::rename(&alpha, base.join("alpha-moved"))?;
        std::os::unix::fs::symlink(&bravo, &alpha)?;
        assert_eq!(alpha.canonicalize()?, bravo);

        assert_eq!(store.current_incremental_base_for_root(&bravo)?, None);
        assert_eq!(store.current_incremental_base_for_root(&alpha)?, None);
        let recorded = alpha.to_str().context("UTF-8")?;
        assert!(!Store::matches_recorded_root(&bravo, recorded)?);
        let mut reader = Store::open_read_only(&path)?;
        reader.restrict_snapshot_reads_to_root(&bravo)?;
        assert_eq!(reader.current_snapshot_id()?, None);
        assert!(reader.completed_snapshot(&snapshot)?.is_none());
        assert!(reader.scan("alpha")?.is_none());
        for target in [&bravo, &bravo.join("app")] {
            let mut reader = Store::open_read_only(&path)?;
            assert_eq!(
                reader.try_restrict_to_enclosing_scan_root("alpha", target)?,
                None
            );
        }

        // 差し替え先のスキャンは別 root への切り替えとして、元の履歴を退避する。
        scan(&mut store, "bravo", &bravo)?;
        let displaced: String = store.connection.query_row(
            "SELECT scan_id FROM displaced_repository_currents",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(displaced, "alpha");
        Ok(())
    }

    /// 旧表記のまま記録された root を、DB のパスを開かずに照合する。
    #[test]
    fn recorded_short_names_select_only_their_own_root() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        for (id, root) in [
            ("short", r"C:\Users\RUNNER~1\repo"),
            ("mixed", r"\\?\C:\Users\RUNNER~1\repo"),
            ("foreign", r"C:\Users\RUNNER~2\repo"),
        ] {
            start_scan_with_recorded_notation(&mut store, id, Path::new(root))?;
        }
        let root = r"\\?\C:\Users\runneradmin\repo";
        let short = r"\\?\C:\Users\RUNNER~1\repo";
        for (short, expected) in [(Some(short), true), (None, false)] {
            store.snapshot_roots_json =
                Some(store.recorded_roots_json(&RootNotations::windows(root, short))?);
            assert_eq!(store.scan("short")?.is_some(), expected, "{short:?}");
            assert_eq!(store.scan("mixed")?.is_some(), expected, "{short:?}");
            assert!(store.scan("foreign")?.is_none(), "{short:?}");
        }
        Ok(())
    }

    /// 追加の表記がなければ、root の固定で履歴を走査しない。
    #[test]
    fn recorded_roots_are_only_searched_for_distinct_short_names() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let root = r"\\?\C:\Users\runneradmin\repo";
        let short = r"\\?\C:\Users\RUNNER~1\repo";
        let recorded = r"C:\Users\RUNNER~1\repo";
        start_scan_with_recorded_notation(&mut store, "short", Path::new(recorded))?;
        let roots = |short| -> Result<Vec<String>> {
            let notations = RootNotations::windows(root, Some(short));
            Ok(serde_json::from_str(
                &store.recorded_roots_json(&notations)?,
            )?)
        };
        let derived = [root, r"C:\Users\runneradmin\repo"];
        assert_eq!(roots(short)?, [derived[0], derived[1], recorded]);
        assert_eq!(roots(root)?, derived);

        // scans を読めない状態にして、走査の有無を直接確かめる。
        store
            .connection
            .execute_batch("PRAGMA foreign_keys=OFF; ALTER TABLE scans RENAME TO hidden_scans;")?;
        assert!(roots(short).is_err());
        assert_eq!(roots(root)?, derived);
        Ok(())
    }

    #[test]
    fn enclosing_scan_root_accepts_descendants_by_path_component() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        for name in ["repo/apps/web", "repo-other", "foreign"] {
            std::fs::create_dir_all(base.join(name))?;
        }
        let path = base.join("store.sqlite");
        let mut writer = Store::open(&path)?;
        writer.start_scan("base", &base.join("repo"), false)?;
        writer.start_scan("foreign", &base.join("foreign"), false)?;
        for (target, relative) in [
            ("repo", Some("")),
            ("repo/apps/web", Some("apps/web")),
            ("repo-other", None),
            ("foreign", None),
            ("", None),
        ] {
            let mut reader = Store::open_read_only(&path)?;
            let bound = reader.try_restrict_to_enclosing_scan_root("base", &base.join(target))?;
            assert_eq!(bound.as_deref(), relative.map(Path::new), "{target}");
            let inside = relative.is_some();
            assert_eq!(reader.snapshot_roots_json.is_some(), inside, "{target}");
            assert!(reader.scan("base")?.is_some(), "{target}");
            // 固定した後は、対象の親としてスキャンした root だけが見える。
            assert_eq!(reader.scan("foreign")?.is_none(), inside, "{target}");
        }
        let mut reader = Store::open_read_only(&path)?;
        assert_eq!(
            reader.try_restrict_to_enclosing_scan_root("missing", &base.join("repo"))?,
            None
        );
        Ok(())
    }

    const ROOT_NOTATIONS: [(&str, &str); 2] = [("plain", "/repo"), ("slash", "/repo/")];

    /// 同じ root の 2 表記と、現在の Store を占める別 root を持つ旧 Store。
    fn store_with_two_root_notations() -> Result<(Store, BTreeMap<&'static str, String>)> {
        let mut store = Store::open_in_memory()?;
        let mut snapshots = BTreeMap::new();
        for (id, root) in ROOT_NOTATIONS.into_iter().chain([("foreign", "/foreign")]) {
            store.start_scan(id, Path::new(root), false)?;
            for event in empty_scan_events(id) {
                store.ingest_event(&event)?;
            }
            store.finish_scan(id, "completed", None, true)?;
            let snapshot = store
                .snapshot_id_for_source("scan", id)?
                .context("完了したスキャン")?;
            snapshots.insert(id, snapshot);
        }
        assert_eq!(
            store.current_snapshot_id()?,
            Some(snapshots["foreign"].clone())
        );
        let roots = ROOT_NOTATIONS.map(|(_, root)| root);
        store.snapshot_roots_json = Some(serde_json::to_string(&roots)?);
        Ok((store, snapshots))
    }

    #[test]
    fn displaced_root_notations_resolve_to_the_latest_success_in_any_row_order() -> Result<()> {
        let (store, snapshots) = store_with_two_root_notations()?;
        let mut checked = 0;
        for (newest, _) in ROOT_NOTATIONS {
            for (id, _) in ROOT_NOTATIONS {
                let day = if id == newest { "02" } else { "01" };
                let at = format!("2026-01-{day}T00:00:00.000Z");
                store.connection.execute(
                    "UPDATE scans SET started_at=?2, completed_at=?2 WHERE id=?1",
                    params![id, at],
                )?;
                store.connection.execute(
                    "UPDATE completed_snapshots SET created_at=?2 WHERE scan_id=?1",
                    params![id, at],
                )?;
            }
            for order in [[0, 1], [1, 0]] {
                store
                    .connection
                    .execute("DELETE FROM displaced_repository_currents", [])?;
                for index in order {
                    let (id, root) = ROOT_NOTATIONS[index];
                    store.connection.execute(
                        "INSERT INTO displaced_repository_currents(root, snapshot_id, scan_id)
                         VALUES (?1, ?2, ?3)",
                        params![root, snapshots[id], id],
                    )?;
                }
                let context = format!("newest={newest}, order={order:?}");
                assert_eq!(
                    store.current_snapshot_id()?.as_ref(),
                    Some(&snapshots[newest]),
                    "{context}"
                );
                assert_eq!(
                    store.latest_successful_id()?.as_deref(),
                    Some(newest),
                    "{context}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 4);

        // 時刻まで同じなら、後から退避した行を選ぶ。
        store.connection.execute_batch(
            "UPDATE scans SET started_at='2026-01-01T00:00:00.000Z',
                              completed_at='2026-01-01T00:00:00.000Z';
             UPDATE completed_snapshots SET created_at='2026-01-01T00:00:00.000Z';",
        )?;
        for order in [[0, 1], [1, 0]] {
            store
                .connection
                .execute("DELETE FROM displaced_repository_currents", [])?;
            for index in order {
                let (id, root) = ROOT_NOTATIONS[index];
                store.connection.execute(
                    "INSERT INTO displaced_repository_currents(root, snapshot_id, scan_id)
                     VALUES (?1, ?2, ?3)",
                    params![root, snapshots[id], id],
                )?;
            }
            let (last, _) = ROOT_NOTATIONS[order[1]];
            assert_eq!(store.latest_successful_id()?.as_deref(), Some(last));
        }
        Ok(())
    }

    #[test]
    fn displaced_root_uses_a_later_overlay_even_when_its_scan_is_older() -> Result<()> {
        let (store, snapshots) = store_with_two_root_notations()?;
        // build / runtime の昇格は scan を増やさず、スナップショットだけを新しくする。
        store.connection.execute_batch(
            "UPDATE scans SET completed_at='2026-01-01T00:00:00.000Z' WHERE id='slash';
             UPDATE completed_snapshots SET created_at='2026-01-03T00:00:00.000Z'
              WHERE scan_id='slash';
             UPDATE scans SET completed_at='2026-01-02T00:00:00.000Z' WHERE id='plain';
             UPDATE completed_snapshots SET created_at='2026-01-02T00:00:00.000Z'
              WHERE scan_id='plain';
             DELETE FROM displaced_repository_currents;",
        )?;
        for id in ["slash", "plain"] {
            store.connection.execute(
                "INSERT INTO displaced_repository_currents(root, snapshot_id, scan_id)
                 SELECT root, ?2, id FROM scans WHERE id=?1",
                params![id, snapshots[id]],
            )?;
        }
        assert_eq!(
            store.current_snapshot_id()?.as_ref(),
            Some(&snapshots["slash"])
        );
        Ok(())
    }

    #[test]
    fn legacy_observed_currents_resolve_by_start_time_not_storage_order() -> Result<()> {
        let (store, snapshots) = store_with_two_root_notations()?;
        store
            .connection
            .execute_batch("DROP TABLE displaced_repository_currents")?;
        let mut checked = 0;
        for (newest, _) in ROOT_NOTATIONS {
            for order in [[0, 1], [1, 0]] {
                store
                    .connection
                    .execute("DELETE FROM scans WHERE id LIKE 'observer-%'", [])?;
                // 完了時に昇格した親子関係も観測に数えるため、より古い時刻にする。
                store
                    .connection
                    .execute("UPDATE scans SET started_at='2025-01-01T00:00:00.000Z'", [])?;
                for index in order {
                    let (id, _) = ROOT_NOTATIONS[index];
                    let day = if id == newest { "02" } else { "01" };
                    store.connection.execute(
                        "INSERT INTO scans(id, root, status, strict, started_at,
                                           protocol_version, parent_snapshot_id)
                         VALUES (?1, '/foreign', 'failed', 0, ?2, '1.0', ?3)",
                        params![
                            format!("observer-{id}"),
                            format!("2026-01-{day}T00:00:00.000Z"),
                            snapshots[id]
                        ],
                    )?;
                }
                assert_eq!(
                    store.current_snapshot_id()?.as_ref(),
                    Some(&snapshots[newest]),
                    "newest={newest}, order={order:?}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 4);
        Ok(())
    }

    /// 旧 Store と同じく、渡された表記のまま root を記録したスキャンを始める。
    fn start_scan_with_recorded_notation(store: &mut Store, id: &str, root: &Path) -> Result<()> {
        store.start_scan(id, root, false)?;
        let updated = store.connection.execute(
            "UPDATE scans SET root=?2 WHERE id=?1",
            params![id, root.to_str().context("UTF-8")?],
        )?;
        assert_eq!(updated, 1);
        Ok(())
    }

    /// 昇格で current の root が変わらなくても、その root の退避行は残さない。
    fn assert_same_root_promotion_retires(current: &Path, stale: &Path) -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let scan = |store: &mut Store, id: &str, root: &Path| -> Result<()> {
            start_scan_with_recorded_notation(store, id, root)?;
            for event in empty_scan_events(id) {
                store.ingest_event(&event)?;
            }
            store.finish_scan(id, "completed", None, true)?;
            Ok(())
        };
        let displaced = |store: &Store| -> Result<Vec<String>> {
            Ok(store
                .connection
                .prepare("SELECT scan_id FROM displaced_repository_currents ORDER BY scan_id")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        };
        scan(&mut store, "stale", stale)?;
        scan(&mut store, "foreign", Path::new("/foreign"))?;
        scan(&mut store, "current", current)?;
        // 以前の版が、同じ root の表記の変更を切り替えとして退避した状態。
        store.connection.execute(
            "INSERT OR REPLACE INTO displaced_repository_currents(root, snapshot_id, scan_id)
             SELECT scan.root, source.snapshot_id, scan.id
               FROM scans scan
               JOIN snapshot_sources source
                 ON source.source_kind='scan' AND source.source_attempt_id=scan.id
              WHERE scan.id='stale'",
            [],
        )?;
        assert_eq!(displaced(&store)?, ["foreign", "stale"]);
        scan(&mut store, "rescan", current)?;
        assert_eq!(displaced(&store)?, ["foreign"]);
        store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 0,
            ..Default::default()
        })?;
        assert_eq!(store.snapshot_id_for_source("scan", "stale")?, None);
        assert!(store.snapshot_id_for_source("scan", "foreign")?.is_some());
        assert!(store.snapshot_id_for_source("scan", "rescan")?.is_some());
        Ok(())
    }

    #[test]
    fn same_root_promotion_retires_its_own_displaced_row() -> Result<()> {
        assert_same_root_promotion_retires(Path::new("/repo"), Path::new("/repo"))
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn same_root_promotion_retires_its_old_notation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let canonical = temp.path().canonicalize()?;
        let legacy = Path::new("/").join(canonical.strip_prefix("/private")?);
        assert_same_root_promotion_retires(&canonical, &legacy)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rescanning_with_the_canonical_root_retires_its_old_notation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repository = temp.path().join("repo");
        std::fs::create_dir(&repository)?;
        let canonical = repository.canonicalize()?;
        let legacy = Path::new("/").join(canonical.strip_prefix("/private")?);
        let mut store = Store::open_in_memory()?;
        let mut scan = |id: &str, root: &Path| -> Result<(String, Vec<String>)> {
            start_scan_with_recorded_notation(&mut store, id, root)?;
            for event in empty_scan_events(id) {
                store.ingest_event(&event)?;
            }
            store.finish_scan(id, "completed", None, true)?;
            let snapshot = store.current_snapshot_id()?.context("current")?;
            let displaced = if table_exists(&store.connection, "displaced_repository_currents")? {
                store
                    .connection
                    .prepare("SELECT scan_id FROM displaced_repository_currents ORDER BY scan_id")?
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            Ok((snapshot, displaced))
        };
        let foreign = Path::new("/foreign");
        let (old, displaced) = scan("legacy-1", &legacy)?;
        assert!(displaced.is_empty());
        // 表記だけの変更は別リポジトリへの切り替えではない。
        assert!(scan("canonical-1", &canonical)?.1.is_empty());
        assert_eq!(scan("foreign-1", foreign)?.1, ["canonical-1"]);
        assert_eq!(scan("legacy-2", &legacy)?.1, ["canonical-1", "foreign-1"]);
        assert_eq!(scan("foreign-2", foreign)?.1, ["canonical-1", "legacy-2"]);
        // 正規の表記で current に戻ると、旧表記の退避行も不要になる。
        assert_eq!(scan("canonical-2", &canonical)?.1, ["foreign-2"]);
        store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 0,
            ..Default::default()
        })?;
        assert!(store.completed_snapshot(&old)?.is_none());
        assert_eq!(store.snapshot_id_for_source("scan", "legacy-2")?, None);
        assert!(store.snapshot_id_for_source("scan", "foreign-2")?.is_some());
        Ok(())
    }

    #[test]
    fn snapshot_name_limit_rolls_back_overflow_and_preserves_reads() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let snapshot = store.current_snapshot_id()?.context("current snapshot")?;
        store.connection.execute(
            "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i < 1023)
             INSERT INTO snapshot_names SELECT 'name-' || i, ?1, '2026-01-01T00:00:00Z' FROM ids",
            [&snapshot],
        )?;
        store.create_snapshot_name("last", &snapshot)?;
        store
            .create_snapshot_name("overflow", &snapshot)
            .expect_err("上限超過");
        assert_eq!(store.snapshot_id_for_name("overflow")?, None);
        assert_eq!(
            store.completed_snapshot_details(&snapshot)?.names.len(),
            1024
        );
        Ok(())
    }

    #[test]
    fn snapshot_names_are_immutable_and_resolve_canonical_completed_details() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let snapshot_id = store.current_snapshot_id()?.context("current snapshot")?;

        store.create_snapshot_name("zeta", &snapshot_id)?;
        store.create_snapshot_name("alpha-1", &snapshot_id)?;
        assert_eq!(
            store
                .snapshot_names()?
                .into_iter()
                .map(|record| record.name)
                .collect::<Vec<_>>(),
            vec!["alpha-1", "zeta"]
        );
        assert_eq!(
            store.resolve_completed_snapshot_selector("ALPHA-1")?,
            snapshot_id
        );
        assert_eq!(
            store.resolve_completed_snapshot_selector(&snapshot_id)?,
            snapshot_id
        );
        assert_eq!(
            store.resolve_completed_snapshot_selector("current")?,
            snapshot_id
        );

        let details = store.completed_snapshot_details(&snapshot_id)?;
        assert_eq!(details.snapshot.status, "completed");
        assert_eq!(
            details.snapshot.source_revision.as_deref(),
            Some("fixture-revision")
        );
        assert_eq!(details.snapshot.profile_ids, vec!["web:production:server"]);
        assert_eq!(details.names, vec!["alpha-1", "zeta"]);
        assert_eq!(details.coverage.profiles, 1);
        assert_eq!(details.coverage.completeness, vec!["syntax-complete"]);

        for invalid in [
            "",
            "current",
            "LATEST",
            "snapshot:short",
            "-leading",
            "contains space",
            "日本語",
        ] {
            let error = store
                .create_snapshot_name(invalid, &snapshot_id)
                .unwrap_err()
                .to_string();
            assert!(error.contains("snapshot name"), "{invalid:?}: {error}");
        }
        let too_long = "a".repeat(65);
        assert!(
            store
                .create_snapshot_name(&too_long, &snapshot_id)
                .unwrap_err()
                .to_string()
                .contains("snapshot name")
        );
        assert!(
            store
                .create_snapshot_name("ALPHA-1", &snapshot_id)
                .unwrap_err()
                .to_string()
                .contains("already exists")
        );
        assert!(
            store
                .resolve_completed_snapshot_selector("latest")
                .unwrap_err()
                .to_string()
                .contains("reserved")
        );
        assert!(
            store
                .resolve_completed_snapshot_selector("missing")
                .unwrap_err()
                .to_string()
                .contains("was not found")
        );

        let update_error = store
            .connection
            .execute(
                "UPDATE snapshot_names SET name='renamed' WHERE name='alpha-1'",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(update_error.contains("snapshot names are immutable"));
        let delete_error = store
            .connection
            .execute("DELETE FROM snapshot_names WHERE name='alpha-1'", [])
            .unwrap_err()
            .to_string();
        assert!(delete_error.contains("snapshot names are immutable"));

        store.start_scan("failed-scan", Path::new("/tmp/failed"), false)?;
        store.finish_scan("failed-scan", "failed", Some("worker failed"), false)?;
        assert_eq!(store.snapshot_id_for_scan_selection("failed-scan")?, None);
        assert!(
            store
                .create_snapshot_name("failed", "failed-scan")
                .unwrap_err()
                .to_string()
                .contains("completed snapshot")
        );
        Ok(())
    }

    #[test]
    fn completed_snapshot_identity_is_stable_across_attempt_timestamps_and_stores() -> Result<()> {
        let fixture =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson");
        let mut first = Store::open_in_memory()?;
        ingest_protocol_fixture(&mut first, fixture)?;
        let first_id = first.current_snapshot_id()?.context("first snapshot")?;

        let mut second = Store::open_in_memory()?;
        ingest_protocol_fixture(&mut second, fixture)?;
        second.connection.execute(
            "UPDATE scans SET started_at='2099-01-01T00:00:00.000Z',
                              completed_at='2099-01-01T00:00:01.000Z'
              WHERE id='scan-golden'",
            [],
        )?;
        let second_id = second.current_snapshot_id()?.context("second snapshot")?;

        assert_eq!(first_id, second_id);
        assert!(first_id.starts_with("snapshot:sha256:"));
        assert!(second.verify_snapshot_integrity(&second_id)?.valid);
        Ok(())
    }

    #[test]
    fn analysis_proof_separates_equal_graphs_but_ignores_reuse_observation() -> Result<()> {
        let fixture =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson");
        let mut store = Store::open_in_memory()?;
        for (scan_id, plan_id, input_digest, context_fingerprint, reused) in [
            ("analysis-cold", "plan-a", "input-a", "context-a", false),
            ("analysis-warm", "plan-a", "input-a", "context-a", true),
            (
                "analysis-different",
                "plan-b",
                "input-b",
                "context-b",
                false,
            ),
        ] {
            stage_protocol_fixture_with_scan_id(
                &mut store,
                fixture,
                scan_id,
                Some("fixture-revision"),
            )?;
            let row = analysis_identity_row(scan_id, context_fingerprint, reused);
            store.initialize_analysis_unit_ledger(
                scan_id,
                "depgraph-analysis-unit-v2",
                Some(plan_id),
                Some(input_digest),
                &[row],
            )?;
        }

        store.finish_scan("analysis-cold", "completed", None, true)?;
        store.finish_scan("analysis-warm", "completed", None, false)?;
        store.finish_scan("analysis-different", "completed", None, false)?;

        let cold = store
            .snapshot_id_for_source("scan", "analysis-cold")?
            .context("cold analysis snapshot")?;
        let warm = store
            .snapshot_id_for_source("scan", "analysis-warm")?
            .context("warm analysis snapshot")?;
        let different = store
            .snapshot_id_for_source("scan", "analysis-different")?
            .context("different analysis snapshot")?;
        assert_eq!(cold, warm, "reused is an execution observation");
        assert_ne!(cold, different, "analysis context is part of the proof");
        let snapshot_count: i64 =
            store
                .connection
                .query_row("SELECT COUNT(*) FROM completed_snapshots", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(snapshot_count, 2);
        Ok(())
    }

    #[test]
    fn prospective_scan_identity_matches_later_promotion() -> Result<()> {
        let fixture =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson");
        let mut store = Store::open_in_memory()?;
        let scan_id = stage_protocol_fixture(&mut store, fixture, Some("fixture-revision"))?;
        store.validate_scan(&scan_id)?;

        let prospective = store.prospective_scan_snapshot_id(&scan_id)?;
        store.finish_scan(&scan_id, "completed", None, true)?;

        assert_eq!(
            store.snapshot_id_for_source("scan", &scan_id)?.as_deref(),
            Some(prospective.as_str())
        );
        Ok(())
    }

    #[test]
    fn invalid_staging_scan_cannot_be_promoted_by_calling_finish_directly() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;

        let error = store
            .finish_scan("scan-1", "completed", None, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot be promoted before validation"));
        assert_eq!(store.latest_successful_id()?, None);
        assert_eq!(store.scan("scan-1")?.unwrap().status, "staging");
        Ok(())
    }

    #[test]
    fn latest_attempt_uses_insertion_order_when_timestamps_collide() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("z-earlier", Path::new("/tmp/project"), false)?;
        store.start_scan("a-later", Path::new("/tmp/project"), false)?;
        store
            .connection
            .execute("UPDATE scans SET started_at='2026-01-01T00:00:00.000Z'", [])?;

        assert_eq!(store.latest_attempt_id()?.as_deref(), Some("a-later"));
        Ok(())
    }

    #[test]
    fn merged_coverage_intersects_completeness_independent_of_worker_order() {
        let complete = json!({
            "profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,
            "dependency_sites":1,"resolved":1,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        let incomplete = json!({
            "profiles":1,"files_discovered":1,"files_analyzed":0,"files_skipped":1,
            "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":1,"project_code_executed":false,
            "completeness":[],"reasons":["unsupported_syntax"]
        });

        for merged in [
            merge_coverage(complete.clone(), incomplete.clone()),
            merge_coverage(incomplete.clone(), complete.clone()),
        ] {
            assert_eq!(merged["profiles"], 2);
            assert_eq!(merged["files_skipped"], 1);
            assert_eq!(merged["unsupported_syntax"], 1);
            assert_eq!(merged["completeness"], json!([]));
            assert_eq!(merged["reasons"], json!(["unsupported_syntax"]));
        }
    }

    #[test]
    fn profile_completed_coverage_round_trips_in_deterministic_profile_order() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        let empty_profile_coverage = json!({
            "profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        for (seq, id) in [(1, "z-profile"), (2, "a-profile")] {
            let mut declared = common("profile_declared", seq);
            declared["profile"] = json!({
                "id":id,"language":"fixture","features":[],"environment":{},"properties":{}
            });
            store.ingest_event(&declared)?;
        }
        for (seq, id) in [(3, "z-profile"), (4, "a-profile")] {
            let mut completed = common("profile_completed", seq);
            completed["profile_id"] = json!(id);
            completed["coverage"] = empty_profile_coverage.clone();
            store.ingest_event(&completed)?;
        }
        let mut completed = common("scan_completed", 5);
        completed["coverage"] = json!({
            "profiles":2,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        store.ingest_event(&completed)?;

        store.validate_scan("scan-1")?;
        let declaration = store
            .load_scan_profile_declaration("scan-1", "z-profile")?
            .context("stored profile declaration")?;
        assert_eq!(declaration["id"], "z-profile");
        assert!(declaration.get("coverage").is_none());
        assert!(
            store
                .load_scan_profile_declaration("scan-1", "missing-profile")?
                .is_none()
        );
        store.finish_scan("scan-1", "completed", None, true)?;
        let snapshot = store.load_snapshot("scan-1")?;
        assert_eq!(
            snapshot
                .profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            vec!["a-profile", "z-profile"]
        );
        assert!(snapshot.profiles.iter().all(|profile| {
            profile
                .coverage
                .as_ref()
                .is_some_and(|coverage| coverage.profiles == 1)
        }));
        assert_eq!(snapshot.coverage.profiles, 2);
        Ok(())
    }

    #[test]
    fn rust_semantic_graph_round_trips_canonical_identities_and_site_less_evidence() -> Result<()> {
        let events: Vec<Value> = RUST_SEMANTIC_GOLDEN
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?;
        let scan_id = "scan-rust-semantic-golden";
        let mut store = Store::open_in_memory()?;
        store.start_scan(scan_id, Path::new("/fixture"), false)?;
        for event in &events {
            store.ingest_event(event)?;
        }
        store.validate_scan(scan_id)?;
        store.finish_scan(scan_id, "completed", None, true)?;

        let snapshot = store.load_snapshot(scan_id)?;
        assert_eq!(snapshot.coverage.completeness, vec!["syntax-complete"]);
        assert_eq!(snapshot.profiles.len(), 1);
        assert_eq!(
            snapshot.profiles[0]
                .coverage
                .as_ref()
                .expect("completed Rust profile coverage")
                .completeness,
            vec!["syntax-complete"]
        );
        assert!(
            !snapshot
                .coverage
                .completeness
                .iter()
                .any(|level| level == "semantic-complete")
        );
        let expected_nodes: Vec<_> = events
            .iter()
            .filter(|event| event["event"] == "node_upsert")
            .map(|event| &event["node"])
            .collect();
        assert_eq!(snapshot.nodes.len(), expected_nodes.len());
        for expected in expected_nodes {
            let id = expected["id"].as_str().expect("fixture node ID");
            let loaded = snapshot
                .nodes
                .iter()
                .find(|node| node.id == id)
                .unwrap_or_else(|| panic!("missing stored node {id}"));
            assert_eq!(loaded.kind, expected["kind"]);
            assert_eq!(loaded.locator, expected["locator"]);
            assert_eq!(loaded.display_name, expected["display_name"]);
            assert_eq!(loaded.properties, expected["properties"]);
            if matches!(loaded.kind.as_str(), "symbol" | "type") {
                assert!(
                    loaded.properties["canonical_identity"].is_object(),
                    "semantic node {id} lost its canonical identity"
                );
                assert_eq!(loaded.properties["language"], "rust");
                assert_eq!(
                    loaded.properties["crate_identity"],
                    "Cargo.toml#lib:rust_semantic_fixture:src/lib.rs"
                );
            }
        }

        assert!(snapshot.sites.is_empty());
        let expected_edges: Vec<_> = events
            .iter()
            .filter(|event| event["event"] == "edge_upsert")
            .map(|event| &event["edge"])
            .collect();
        assert_eq!(snapshot.edges.len(), expected_edges.len());
        assert_eq!(snapshot.evidence.len(), expected_edges.len());
        let relation_kinds: std::collections::BTreeSet<_> = snapshot
            .edges
            .iter()
            .map(|edge| edge.kind.as_str())
            .collect();
        assert_eq!(
            relation_kinds,
            std::collections::BTreeSet::from(["declares", "extends", "implements", "instantiates"])
        );

        for expected in expected_edges {
            let id = expected["id"].as_str().expect("fixture edge ID");
            let loaded = snapshot
                .edges
                .iter()
                .find(|edge| edge.id == id)
                .unwrap_or_else(|| panic!("missing stored edge {id}"));
            assert_eq!(
                loaded.site_id, None,
                "{} must remain site-less",
                loaded.kind
            );
            assert_eq!(loaded.source, expected["source"]);
            assert_eq!(loaded.target, expected["target"]);
            assert_eq!(loaded.kind, expected["kind"]);
            assert_eq!(loaded.phase, "semantic");
            assert_eq!(loaded.environment, "any");
            assert_eq!(loaded.profile_id, expected["profile_id"]);
            assert_eq!(loaded.resolution_status, "resolved");
            assert_eq!(loaded.precision, "exact");
            assert_eq!(loaded.condition, expected["condition"]);
            assert_eq!(loaded.generated, expected["generated"]);

            let expected_evidence = &expected["evidence"][0];
            let evidence = snapshot
                .evidence
                .iter()
                .find(|item| item.owner_type == "edge" && item.owner_id == id)
                .unwrap_or_else(|| panic!("missing stored semantic evidence for {id}"));
            assert_eq!(evidence.ordinal, 0);
            assert_eq!(evidence.kind, "semantic");
            assert_eq!(evidence.extractor, "rust-analyzer-hir");
            assert_eq!(evidence.extractor_version, "0.0.330");
            assert_eq!(evidence.path, expected_evidence["path"]);
            assert_eq!(evidence.start_line, expected_evidence["start_line"]);
            assert_eq!(evidence.start_column, expected_evidence["start_column"]);
            assert_eq!(evidence.end_line, expected_evidence["end_line"]);
            assert_eq!(evidence.end_column, expected_evidence["end_column"]);
            assert_eq!(
                evidence.detail.as_deref(),
                expected_evidence["detail"].as_str()
            );
            assert_eq!(evidence.properties, expected_evidence["properties"]);
            assert_eq!(evidence.properties["backend"], "rust-analyzer-library");
            assert_eq!(
                evidence.properties["rust_analyzer_revision"],
                "8954b66d43225e62c92e8bbcc8500191b5cceb1e"
            );
        }
        Ok(())
    }

    #[test]
    fn incomplete_coverage_updates_do_not_reconstruct_graph_payloads() -> Result<()> {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        for has_final_coverage in [false, true] {
            let mut store = Store::open_in_memory()?;
            let scan_id = stage_protocol_fixture(&mut store, RUST_SEMANTIC_GOLDEN, None)?;
            if !has_final_coverage {
                store.connection.execute("DELETE FROM coverage", [])?;
            }
            // Cover a worker prefix that recorded execution before it emitted
            // its final coverage, and preserve any existing coverage reasons.
            store.connection.execute(
                "UPDATE scans SET project_code_executed=1 WHERE id=?1",
                [&scan_id],
            )?;
            let mut expected = store.load_snapshot(&scan_id)?.coverage;
            expected.completeness.clear();
            expected
                .reasons
                .push("worker-failure:fixture:memory-limit".to_owned());
            expected.reasons.sort();
            expected.reasons.dedup();

            store
                .connection
                .authorizer(Some(|context: AuthContext<'_>| match context.action {
                    AuthAction::Read {
                        table_name,
                        column_name,
                    } if matches!(table_name, "nodes" | "edges" | "evidence" | "diagnostics")
                        || column_name == "raw_json"
                        || (table_name == "profiles" && column_name == "json") =>
                    {
                        Authorization::Deny
                    }
                    _ => Authorization::Allow,
                }));
            assert!(store.load_snapshot(&scan_id).is_err());
            for _ in 0..2 {
                store.mark_coverage_incomplete(&scan_id, "worker-failure:fixture:memory-limit")?;
            }
            let raw: String = store.connection.query_row(
                "SELECT json FROM coverage WHERE scan_id=?1",
                [&scan_id],
                |row| row.get(0),
            )?;
            assert_eq!(serde_json::from_str::<CoverageRecord>(&raw)?, expected);
            store
                .connection
                .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
            assert_eq!(store.load_snapshot(&scan_id)?.coverage, expected);
            store.finish_scan(&scan_id, "partial", Some("fixture failure"), false)?;
            assert!(
                store
                    .mark_coverage_incomplete(&scan_id, "late mutation")
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_scan_metadata_does_not_reconstruct_graph_payloads() -> Result<()> {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        for status in ["partial", "cancelled"] {
            for has_final_coverage in [false, true] {
                let mut store = Store::open_in_memory()?;
                let scan_id = stage_protocol_fixture(&mut store, RUST_SEMANTIC_GOLDEN, None)?;
                store.record_cache_event(
                    Some(&scan_id),
                    None,
                    CacheLayer::Syntax,
                    Some("fixture-cache-key"),
                    "reject",
                    "fixture-reason",
                )?;
                if !has_final_coverage {
                    store.connection.execute("DELETE FROM coverage", [])?;
                }
                let expected = store.load_snapshot(&scan_id)?;
                let expected_cache_events = store.cache_events_for_scan(&scan_id)?;
                store.finish_scan(&scan_id, status, Some("fixture terminal"), false)?;

                // The terminal projection may count normalized site/profile
                // rows and retain diagnostic raw_json, but it must not parse
                // any graph payload or profile declaration/correlation.
                store
                    .connection
                    .authorizer(Some(|context: AuthContext<'_>| match context.action {
                        AuthAction::Read {
                            table_name,
                            column_name,
                        } if matches!(table_name, "nodes" | "edges" | "evidence")
                            || (table_name == "profiles" && column_name == "json")
                            || (table_name == "sites"
                                && matches!(
                                    column_name,
                                    "condition_json" | "target_ids_json" | "raw_json"
                                )) =>
                        {
                            Authorization::Deny
                        }
                        _ => Authorization::Allow,
                    }));
                let metadata = store.load_terminal_scan_metadata(&scan_id)?;
                assert_eq!(metadata.status, status);
                assert_eq!(metadata.coverage, expected.coverage);
                assert_eq!(metadata.diagnostics, expected.diagnostics);
                assert_eq!(metadata.cache_events, expected_cache_events);
                store
                    .connection
                    .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
            }
        }
        Ok(())
    }

    #[test]
    fn terminal_scan_metadata_rejects_staging_and_completed_scans() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("staging-terminal-metadata", Path::new("/fixture"), false)?;
        let error = store
            .load_terminal_scan_metadata("staging-terminal-metadata")
            .expect_err("staging scans must not use the terminal projection")
            .to_string();
        assert!(error.contains("non-promoted terminal"));

        let scan_id = stage_protocol_fixture(&mut store, RUST_SEMANTIC_GOLDEN, None)?;
        store.finish_scan(&scan_id, "completed", None, true)?;
        let error = store
            .load_terminal_scan_metadata(&scan_id)
            .expect_err("completed scans must use their immutable snapshot")
            .to_string();
        assert!(error.contains("non-promoted terminal"));
        Ok(())
    }

    #[test]
    fn aggregate_and_profile_coverage_must_agree_with_stored_profiles() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        let mut declared = common("profile_declared", 1);
        declared["profile"] = json!({
            "id":"profile-1","language":"fixture","features":[],"environment":{},"properties":{}
        });
        store.ingest_event(&declared)?;
        let mut profile_completed = common("profile_completed", 2);
        profile_completed["profile_id"] = json!("profile-1");
        profile_completed["coverage"] = json!({
            "profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":1,"resolved":1,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        store.ingest_event(&profile_completed)?;
        let mut completed = common("scan_completed", 3);
        completed["coverage"] = json!({
            "profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        store.ingest_event(&completed)?;

        assert!(
            store
                .validate_scan("scan-1")
                .unwrap_err()
                .to_string()
                .contains("profile profile-1 coverage site counts")
        );
        assert!(
            store
                .finish_scan("scan-1", "completed", None, true)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn completion_validation_work_scales_with_sites_not_profile_site_product() -> Result<()> {
        fn validation_work(profile_count: usize) -> Result<usize> {
            use std::sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            };
            let mut store = Store::open_in_memory()?;
            store.start_scan("scan-golden", Path::new("/fixture"), false)?;
            let fixture =
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson");
            for index in 0..profile_count {
                let scoped = fixture
                    .replace("web:production:server", &format!("profile-{index}"))
                    .replace("sha256:", &format!("sha256:{index}:"))
                    .replace("diagnostic:golden", &format!("diagnostic:{index}"))
                    .replace("src/", &format!("project-{index}/src/"));
                let mut events = scoped
                    .lines()
                    .map(serde_json::from_str::<Value>)
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                events.sort_by_key(|event| (event["event"] == "edge_upsert") as u8);
                for event in events {
                    if event["event"] != "scan_started" {
                        store.ingest_event(&event)?;
                    }
                }
            }
            let steps = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&steps);
            store.connection.progress_handler(
                100,
                Some(move || {
                    observed.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            );
            let result = store.validate_scan("scan-golden");
            store.connection.progress_handler(0, None::<fn() -> bool>);
            result?;
            Ok(steps.load(Ordering::Relaxed))
        }
        let small = validation_work(64)?;
        let large = validation_work(512)?;
        // Eight times the graph should not cause 64 times the SQL work.
        // VM instructions make this independent of machine speed and I/O.
        assert!(large <= small * 12 + 100, "small={small}, large={large}");
        Ok(())
    }

    #[test]
    fn aggregate_coverage_cannot_overstate_profile_completeness_or_hide_unsupported_syntax()
    -> Result<()> {
        for (scan_id, profile_completeness, aggregate_completeness, profile_unsupported, needle) in [
            (
                "scan-completeness",
                json!([]),
                json!(["syntax-complete"]),
                0,
                "profile intersection",
            ),
            (
                "scan-unsupported",
                json!([]),
                json!([]),
                1,
                "below the profile maximum",
            ),
        ] {
            let mut store = Store::open_in_memory()?;
            store.start_scan(scan_id, Path::new("/tmp/project"), false)?;
            let mut declared = common("profile_declared", 1);
            declared["scan_id"] = json!(scan_id);
            declared["profile"] = json!({
                "id":"profile-1","language":"fixture","features":[],"environment":{},"properties":{}
            });
            store.ingest_event(&declared)?;

            let mut profile_completed = common("profile_completed", 2);
            profile_completed["scan_id"] = json!(scan_id);
            profile_completed["profile_id"] = json!("profile-1");
            profile_completed["coverage"] = json!({
                "profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
                "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
                "unresolved":0,"unsupported_syntax":profile_unsupported,
                "project_code_executed":false,"completeness":profile_completeness,"reasons":[]
            });
            store.ingest_event(&profile_completed)?;

            let mut completed = common("scan_completed", 3);
            completed["scan_id"] = json!(scan_id);
            completed["coverage"] = json!({
                "profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
                "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
                "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
                "completeness":aggregate_completeness,"reasons":[]
            });
            store.ingest_event(&completed)?;

            let error = store.validate_scan(scan_id).unwrap_err().to_string();
            assert!(
                error.contains(needle),
                "unexpected validation error: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn persists_and_validates_a_resolved_site() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        for node in [
            json!({"id":"file:a","kind":"file","locator":"file://a","display_name":"a","properties":{}}),
            json!({"id":"file:b","kind":"file","locator":"file://b","display_name":"b","properties":{}}),
        ] {
            let mut event = common("node_upsert", 1);
            event["node"] = node;
            store.ingest_event(&event)?;
        }
        let mut site_event = common("dependency_site", 2);
        site_event["site"] = json!({
            "id":"site:1","source":"file:a","kind":"imports","specifier":"./b",
            "profile_id":"fixture:default","resolution_status":"resolved","precision":"exact",
            "condition":{"op":"all","conditions":[]},"target_ids":["file:b"],"evidence":[]
        });
        store.ingest_event(&site_event)?;
        let mut edge_event = common("edge_upsert", 3);
        edge_event["edge"] = json!({
            "id":"edge:1","site_id":"site:1","source":"file:a","target":"file:b",
            "kind":"imports","phase":"source","environment":"any","profile_id":"fixture:default",
            "resolution_status":"resolved","precision":"exact","condition":{"op":"all","conditions":[]},
            "generated":false,"evidence":[]
        });
        store.ingest_event(&edge_event)?;
        let mut completed = common("scan_completed", 4);
        completed["coverage"] = json!({
            "profiles":0,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":1,"resolved":1,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        store.ingest_event(&completed)?;
        store.validate_scan("scan-1")?;
        store.finish_scan("scan-1", "completed", None, true)?;
        let snapshot = store.load_snapshot("scan-1")?;
        assert_eq!(snapshot.nodes.len(), 2);
        assert_eq!(snapshot.sites.len(), 1);
        assert_eq!(snapshot.edges.len(), 1);
        assert_eq!(store.latest_successful_id()?.as_deref(), Some("scan-1"));
        Ok(())
    }

    #[test]
    fn repeated_upserts_replace_evidence_within_and_across_batches() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        let mut node = common("node_upsert", 1);
        node["node"] = json!({
            "id":"file:a","kind":"file","locator":"file://a","display_name":"a","properties":{}
        });
        store.ingest_event(&node)?;

        let site = |seq, details: &[&str]| {
            let mut event = common("dependency_site", seq);
            event["site"] = json!({
                "id":"site:1","source":"file:a","kind":"imports","specifier":"./b",
                "profile_id":"fixture:default","resolution_status":"unresolved",
                "precision":"exact","condition":{"op":"all","conditions":[]},"target_ids":[],
                "evidence":details.iter().map(|detail| json!({
                    "kind":"source","extractor":"fixture","extractor_version":"1.0.0",
                    "path":"a.ts","start_line":1,"start_column":1,
                    "end_line":1,"end_column":2,"detail":detail
                })).collect::<Vec<_>>()
            });
            event
        };
        let first = site(2, &["stale-zero", "stale-one"]);
        let same_batch_replacement = site(3, &["same-batch"]);
        store.ingest_events(&[&first, &same_batch_replacement])?;
        let snapshot = store.load_snapshot("scan-1")?;
        assert_eq!(snapshot.evidence.len(), 1);
        assert_eq!(snapshot.evidence[0].ordinal, 0);
        assert_eq!(snapshot.evidence[0].detail.as_deref(), Some("same-batch"));

        let later_batch_replacement = site(4, &["later-zero", "later-one"]);
        store.ingest_event(&later_batch_replacement)?;
        let snapshot = store.load_snapshot("scan-1")?;
        assert_eq!(snapshot.evidence.len(), 2);
        assert_eq!(snapshot.evidence[0].ordinal, 0);
        assert_eq!(snapshot.evidence[0].detail.as_deref(), Some("later-zero"));
        assert_eq!(snapshot.evidence[1].ordinal, 1);
        assert_eq!(snapshot.evidence[1].detail.as_deref(), Some("later-one"));
        let raw_site: String = store.connection.query_row(
            "SELECT raw_json FROM sites WHERE scan_id='scan-1' AND id='site:1'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(
            serde_json::from_str::<Value>(&raw_site)?["evidence"],
            json!([])
        );
        Ok(())
    }

    #[test]
    fn skipped_occurrence_does_not_require_an_artificial_graph_site() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        for node in [
            json!({"id":"file:a","kind":"file","locator":"file://a","display_name":"a","properties":{}}),
            json!({"id":"file:b","kind":"file","locator":"file://b","display_name":"b","properties":{}}),
        ] {
            let mut event = common("node_upsert", 1);
            event["node"] = node;
            store.ingest_event(&event)?;
        }
        let mut site_event = common("dependency_site", 2);
        site_event["site"] = json!({
            "id":"site:1","source":"file:a","kind":"imports","specifier":"./b",
            "profile_id":"fixture:default","resolution_status":"resolved","precision":"exact",
            "condition":{"op":"all","conditions":[]},"target_ids":["file:b"],"evidence":[]
        });
        store.ingest_event(&site_event)?;
        let mut edge_event = common("edge_upsert", 3);
        edge_event["edge"] = json!({
            "id":"edge:1","site_id":"site:1","source":"file:a","target":"file:b",
            "kind":"imports","phase":"source","environment":"any","profile_id":"fixture:default",
            "resolution_status":"resolved","precision":"exact","condition":{"op":"all","conditions":[]},
            "generated":false,"evidence":[]
        });
        store.ingest_event(&edge_event)?;
        let mut file_completed = common("file_completed", 4);
        file_completed["path"] = json!("a.ts");
        file_completed["discovered_sites"] = json!(2);
        file_completed["emitted_sites"] = json!(1);
        file_completed["skipped_sites"] = json!(1);
        file_completed["skipped"] = json!(true);
        file_completed["reason"] = json!("one occurrence could not be emitted");
        store.ingest_event(&file_completed)?;
        let mut completed = common("scan_completed", 5);
        completed["coverage"] = json!({
            "profiles":0,"files_discovered":1,"files_analyzed":0,"files_skipped":1,
            "dependency_sites":1,"resolved":1,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":1,"project_code_executed":false,
            "completeness":[],"reasons":["unsupported_syntax","skipped_sites"]
        });
        store.ingest_event(&completed)?;

        store.validate_scan("scan-1")?;
        let snapshot = store.load_snapshot("scan-1")?;
        assert_eq!(snapshot.sites.len(), 1);
        assert_eq!(snapshot.file_coverage.len(), 1);
        assert_eq!(snapshot.file_coverage[0].discovered_sites, 2);
        assert_eq!(snapshot.file_coverage[0].emitted_sites, 1);
        assert_eq!(snapshot.file_coverage[0].skipped_sites, 1);
        Ok(())
    }

    #[test]
    fn completed_scans_are_immutable() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-1", Path::new("/tmp/project"), false)?;
        store.finish_scan("scan-1", "failed", Some("fixture"), false)?;
        let mut event = common("diagnostic", 1);
        event["diagnostic"] = json!({
            "id":"diagnostic:late","severity":"warning","code":"late","message":"late"
        });
        let error = store.ingest_event(&event).unwrap_err().to_string();
        assert!(error.contains("immutable"));
        assert!(
            store
                .finish_scan("scan-1", "completed", None, true)
                .unwrap_err()
                .to_string()
                .contains("immutable")
        );
        Ok(())
    }

    #[test]
    fn migrates_v1_store_without_losing_edges() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v1.db");
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=OFF;
             CREATE TABLE scans(id TEXT PRIMARY KEY);
             CREATE TABLE sites(scan_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(scan_id,id));
             CREATE TABLE evidence(
                scan_id TEXT NOT NULL, owner_type TEXT NOT NULL, owner_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL, extractor TEXT NOT NULL, extractor_version TEXT NOT NULL,
                path TEXT NOT NULL, start_line INTEGER NOT NULL, start_column INTEGER NOT NULL,
                end_line INTEGER NOT NULL, end_column INTEGER NOT NULL, raw_json TEXT NOT NULL,
                PRIMARY KEY(scan_id,owner_type,owner_id,ordinal));
             CREATE TABLE diagnostics(
                scan_id TEXT NOT NULL, ordinal INTEGER NOT NULL, severity TEXT NOT NULL,
                code TEXT NOT NULL, message TEXT NOT NULL, path TEXT, adapter TEXT,
                raw_json TEXT NOT NULL, PRIMARY KEY(scan_id,ordinal));
             CREATE TABLE file_coverage(
                scan_id TEXT NOT NULL, path TEXT NOT NULL, discovered_sites INTEGER NOT NULL,
                emitted_sites INTEGER NOT NULL, skipped INTEGER NOT NULL, reason TEXT,
                adapter TEXT NOT NULL, PRIMARY KEY(scan_id,adapter,path));
             CREATE TABLE edges(
                scan_id TEXT NOT NULL, id TEXT NOT NULL, site_id TEXT NOT NULL,
                source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
                phase TEXT NOT NULL, environment TEXT NOT NULL, profile_id TEXT NOT NULL,
                resolution_status TEXT NOT NULL, precision TEXT NOT NULL,
                condition_json TEXT NOT NULL, generated INTEGER NOT NULL, raw_json TEXT NOT NULL,
                PRIMARY KEY(scan_id,id));
             CREATE INDEX edges_scan_source ON edges(scan_id,source);
             CREATE INDEX edges_scan_target ON edges(scan_id,target);
             CREATE INDEX edges_scan_kind ON edges(scan_id,kind);
             PRAGMA user_version=1;",
        )?;
        drop(connection);

        let store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        let site_not_null: i64 = store.connection.query_row(
            "SELECT [notnull] FROM pragma_table_info('edges') WHERE name='site_id'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(site_not_null, 0);
        let evidence_kind: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('evidence') WHERE name='kind'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(evidence_kind, 1);
        let skipped_sites: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('file_coverage') WHERE name='skipped_sites'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(skipped_sites, 1);
        let site_index: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='edges_scan_site'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(site_index, 1);
        let profile_coverage_table: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='profile_coverage'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(profile_coverage_table, 1);
        let build_audits_table: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='build_audits'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(build_audits_table, 1);
        let build_attempts_table: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='build_attempts'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(build_attempts_table, 1);
        for table in [
            "completed_snapshots",
            "snapshot_sources",
            "current_completed_snapshot",
            "syntax_cache",
            "semantic_cache",
            "build_cache",
            "cache_events",
            "incremental_deltas",
            "impact_query_cache",
        ] {
            let count: i64 = store.connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                [table],
                |row| row.get(0),
            )?;
            assert_eq!(count, 1, "missing migrated table {table}");
        }
        assert!(table_has_column(
            &store.connection,
            "scans",
            "mutation_count"
        )?);
        assert!(table_has_column(
            &store.connection,
            "build_attempts",
            "base_snapshot_id"
        )?);
        Ok(())
    }

    #[test]
    fn migrates_v7_current_graph_into_an_immutable_completed_snapshot() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v7.db");
        let mut expected = {
            let mut store = Store::open(&path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
            let base = store.load_snapshot("scan-golden")?;
            let audit = build_attempt_audit("migrated-build");
            store.save_build_audit(&audit)?;
            store.start_build_attempt("scan-golden", &audit)?;
            let protocol = validate_build_ndjson(Cursor::new(build_protocol(
                "migrated-build",
                false,
                "production",
                &canonical_effective_input_id(&base.profiles[0]),
            )))?;
            store.save_build_delta("migrated-build", &protocol)?;
            store.finish_build_attempt("migrated-build", "completed", None, true)?;
            store.load_snapshot("scan-golden")?
        };
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=OFF;
             DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             DROP TABLE impact_query_cache;
             DROP TABLE cache_events;
             DROP TABLE syntax_cache;
             DROP TABLE semantic_cache;
             DROP TABLE build_cache;
             DROP TABLE incremental_deltas;
             DROP TABLE snapshot_names;
             DROP TABLE current_completed_snapshot;
             DROP TABLE snapshot_sources;
             DROP TABLE completed_snapshot_seals;
             DROP TABLE completed_snapshots;
             ALTER TABLE build_attempts DROP COLUMN base_snapshot_id;
             ALTER TABLE scans DROP COLUMN mutation_count;
             ALTER TABLE scans DROP COLUMN source_revision;
             ALTER TABLE scans DROP COLUMN parent_snapshot_id;
             PRAGMA user_version=7;",
        )?;
        drop(connection);
        expected.scan.source_revision = None;

        let store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        let current_id = store
            .current_snapshot_id()?
            .context("migrated current snapshot")?;
        let metadata = store
            .completed_snapshot(&current_id)?
            .context("migrated snapshot metadata")?;
        assert_eq!(metadata.source_kind, "build");
        assert_eq!(metadata.source_attempt_id, "migrated-build");
        assert!(metadata.parent_snapshot_id.is_some());
        assert_eq!(store.load_completed_snapshot(&current_id)?, expected);
        assert_eq!(store.load_snapshot("scan-golden")?, expected);
        assert!(store.verify_snapshot_integrity(&current_id)?.valid);
        Ok(())
    }

    #[test]
    fn migrates_v8_completed_snapshots_without_losing_graphs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v8.db");
        let snapshot_id = {
            let mut store = Store::open(&path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
            store.current_snapshot_id()?.context("v8 snapshot")?
        };
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             DROP TABLE impact_query_cache;
             DROP TABLE incremental_deltas;
             DROP TABLE cache_events;
             DROP TABLE syntax_cache;
             DROP TABLE semantic_cache;
             DROP TABLE build_cache;
             DROP TABLE snapshot_names;
             PRAGMA user_version=8;",
        )?;
        drop(connection);

        let mut store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(snapshot_id.as_str())
        );
        assert!(store.verify_snapshot_integrity(&snapshot_id)?.valid);
        assert!(store.snapshot_names()?.is_empty());
        store.create_snapshot_name("migrated", &snapshot_id)?;
        assert_eq!(
            store.resolve_completed_snapshot_selector("migrated")?,
            snapshot_id
        );
        Ok(())
    }

    #[test]
    fn migrates_v14_by_canonical_validating_and_backfilling_snapshot_seals() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v14.db");
        let snapshot_id = {
            let mut store = Store::open(&path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
            store.current_snapshot_id()?.context("v14 snapshot")?
        };
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             DROP TABLE completed_snapshot_seals;
             PRAGMA user_version=14;",
        )?;
        drop(connection);

        let read_only_error = Store::open_read_only(&path)
            .err()
            .context("old read-only store must require writable migration")?;
        assert!(read_only_error.to_string().contains("schema 14"));

        let mut store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        let stored_seal_count: u64 = store.connection.query_row(
            "SELECT COUNT(*) FROM completed_snapshot_seals",
            [],
            |row| row.get(0),
        )?;
        let snapshot_count: u64 =
            store
                .connection
                .query_row("SELECT COUNT(*) FROM completed_snapshots", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(stored_seal_count, snapshot_count);
        let snapshot = store.load_completed_snapshot(&snapshot_id)?;
        assert_node_page_matches_snapshot(&mut store, &snapshot_id, &snapshot)?;
        Ok(())
    }

    #[test]
    fn v14_snapshot_seal_backfill_rejects_corruption_transactionally() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v14-corrupt.db");
        {
            let mut store = Store::open(&path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
            let base = store.load_snapshot("scan-golden")?;
            let audit = build_attempt_audit("v14-corrupt-build");
            store.save_build_audit(&audit)?;
            store.start_build_attempt("scan-golden", &audit)?;
            let protocol = validate_build_ndjson(Cursor::new(build_protocol(
                "v14-corrupt-build",
                false,
                "production",
                &canonical_effective_input_id(&base.profiles[0]),
            )))?;
            store.save_build_delta("v14-corrupt-build", &protocol)?;
            store.finish_build_attempt("v14-corrupt-build", "completed", None, true)?;
        }
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             DROP TABLE completed_snapshot_seals;
             UPDATE build_attempts
                SET delta_json=json_set(delta_json, '$.coverage.profiles', 'invalid')
              WHERE id='v14-corrupt-build';
             PRAGMA user_version=14;",
        )?;
        drop(connection);

        let error = Store::open(&path)
            .err()
            .context("corrupt v14 store migration must fail")?;
        let error_chain = format!("{error:#}");
        assert!(error_chain.contains("failed to backfill storage seal"));
        assert!(error_chain.contains("canonical"));
        let connection = Connection::open(&path)?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, 14);
        let seal_table_count: u64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master
              WHERE type='table' AND name='completed_snapshot_seals'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(seal_table_count, 0);
        Ok(())
    }

    #[test]
    fn v17_legacy_snapshot_migrates_after_v1_seal_verification_and_reseals_v2() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("v17-legacy.db");
        let snapshot_id = downgrade_completed_store_to_v17(&path)?;

        // Migration-compatible read handles may inspect the old graph before
        // the writer opens and upgrades it; their projection must not assume
        // the v18 provenance columns already exist.
        let legacy = Store::open_read_only_for_migration(&path)?;
        let legacy_snapshot = legacy.load_completed_snapshot(&snapshot_id)?;
        assert_eq!(
            (
                legacy_snapshot.scan.health_policy_config_digest,
                legacy_snapshot.scan.health_analyzer_version,
                legacy_snapshot.scan.health_finding_contract_version,
            ),
            (None, None, None)
        );

        let store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        let scan_id = store
            .completed_snapshot(&snapshot_id)?
            .context("legacy completed snapshot")?
            .scan_id;
        let scan = store.scan(&scan_id)?.context("legacy scan")?;
        assert_eq!(
            (
                scan.health_policy_config_digest,
                scan.health_analyzer_version,
                scan.health_finding_contract_version,
            ),
            (None, None, None)
        );
        assert_eq!(
            store.connection.query_row(
                "SELECT seal_version FROM completed_snapshot_seals WHERE snapshot_id=?1",
                [&snapshot_id],
                |row| row.get::<_, i64>(0),
            )?,
            COMPLETED_SNAPSHOT_SEAL_VERSION
        );
        store
            .completed_snapshot_details(&snapshot_id)
            .expect("migrated v2 seal validates");
        Ok(())
    }

    #[test]
    fn v17_legacy_seal_tampering_is_rejected_without_migration() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("v17-legacy-tampered.db");
        downgrade_completed_store_to_v17(&path)?;
        let connection = Connection::open(&path)?;
        connection.execute(
            "UPDATE scans SET root='/tampered' WHERE id='scan-golden'",
            [],
        )?;
        drop(connection);

        let error = Store::open(&path)
            .err()
            .context("tampered v1 seal must fail before v18 migration")?;
        let error_chain = format!("{error:#}");
        assert!(
            error_chain.contains("legacy storage seal mismatch"),
            "{error_chain}"
        );
        let connection = Connection::open(&path)?;
        assert_eq!(
            connection.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
            17
        );
        Ok(())
    }

    #[test]
    fn v17_incomplete_legacy_seals_are_rejected_without_migration() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("v17-legacy-incomplete.db");
        downgrade_completed_store_to_v17(&path)?;
        let connection = Connection::open(&path)?;
        connection.execute("DELETE FROM completed_snapshot_seals", [])?;
        drop(connection);

        let error = Store::open(&path)
            .err()
            .context("incomplete v1 seals must fail closed")?;
        let error_chain = format!("{error:#}");
        assert!(
            error_chain.contains("seals are incomplete"),
            "{error_chain}"
        );
        let connection = Connection::open(&path)?;
        assert_eq!(
            connection.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
            17
        );
        Ok(())
    }

    #[test]
    fn v17_store_missing_scans_table_is_rejected_without_migration() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("v17-missing-scans.db");
        drop(Store::open(&path)?);
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=OFF;
             DROP TABLE scans;
             PRAGMA user_version=17;",
        )?;
        drop(connection);
        let before = store_semantic_snapshot(&path)?;

        let error = Store::open(&path)
            .err()
            .context("missing scans table must reject v18 migration")?;
        assert!(
            format!("{error:#}").contains("store schema 17 is missing scans table"),
            "unexpected migration error: {error:#}"
        );
        assert_eq!(store_semantic_snapshot(&path)?, before);
        assert_eq!(
            Connection::open(&path)?
                .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
            17
        );
        Ok(())
    }

    #[test]
    fn v17_foreign_key_violation_rolls_back_the_entire_v18_migration() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("v17-foreign-key-violation.db");
        downgrade_completed_store_to_v17(&path)?;
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO snapshot_names(name, snapshot_id, named_at)
             VALUES ('orphan', 'snapshot:sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
                     '2026-08-31T00:00:00.000Z');",
        )?;
        drop(connection);
        let before = store_semantic_snapshot(&path)?;

        let error = Store::open(&path)
            .err()
            .context("v17 foreign key violation must reject migration")?;
        assert!(
            format!("{error:#}").contains("migration left 1 foreign key violations"),
            "unexpected migration error: {error:#}"
        );
        assert_eq!(store_semantic_snapshot(&path)?, before);

        let connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        assert_eq!(
            connection.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
            17
        );
        assert!(!schema::table_has_column(
            &connection,
            "scans",
            "health_policy_config_digest"
        )?);
        assert_eq!(
            connection.query_row(
                "SELECT DISTINCT seal_version FROM completed_snapshot_seals",
                [],
                |row| row.get::<_, i64>(0),
            )?,
            1
        );
        Ok(())
    }

    #[test]
    fn v15_foreign_key_violation_rolls_back_the_entire_v16_migration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v15-foreign-key-violation.db");
        drop(Store::open(&path)?);
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=OFF;
             DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             INSERT INTO snapshot_names(name, snapshot_id, named_at)
             VALUES ('orphan', 'snapshot:sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
                     '2026-08-09T00:00:00.000Z');
             PRAGMA user_version=15;",
        )?;
        drop(connection);
        let before = store_semantic_snapshot(&path)?;

        let error = Store::open(&path)
            .err()
            .context("v15 foreign key violation must reject migration")?;
        assert!(
            format!("{error:#}").contains("migration left 1 foreign key violations"),
            "unexpected migration error: {error:#}"
        );
        assert_eq!(store_semantic_snapshot(&path)?, before);

        let connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        assert_eq!(
            connection.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
            15
        );
        assert_eq!(
            connection.query_row(
                "SELECT COUNT(*) FROM sqlite_schema
                  WHERE type='table' AND name='runtime_import_operation_owners'",
                [],
                |row| row.get::<_, u64>(0),
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn genuine_v15_store_migrates_to_exact_v17_staging_schema() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v15-genuine.db");
        let current_snapshot_id = {
            let mut store = Store::open(&path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
            store.current_snapshot_id()?.context("current snapshot")?
        };
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             PRAGMA user_version=15;",
        )?;
        drop(connection);

        let store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        validate_runtime_import_operation_ownership_schema_and_rows(&store.connection)?;
        validate_scan_operation_staging_schema_and_rows(&store.connection)?;
        validate_store_foreign_keys(&store.connection, STORE_SCHEMA_VERSION)?;
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current_snapshot_id.as_str())
        );
        assert_eq!(
            store.connection.query_row(
                "SELECT COUNT(*) FROM scan_operation_staging
                  WHERE substr(operation_id, 1, length(?1))=?1",
                [LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX],
                |row| row.get::<_, u64>(0),
            )?,
            1
        );
        Ok(())
    }

    #[test]
    fn v15_late_v17_candidate_failure_rolls_back_the_entire_migration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v15-late-v17-candidate-failure.db");
        {
            let mut store = Store::open(&path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
        }
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             DELETE FROM snapshot_sources
              WHERE source_kind='scan' AND source_attempt_id='scan-golden';
             PRAGMA user_version=15;",
        )?;
        drop(connection);
        let before = store_semantic_snapshot(&path)?;
        assert_eq!(before.version, 15);

        let error = Store::open(&path)
            .err()
            .context("late-invalid v15 legacy candidate must reject migration")?;
        assert!(
            format!("{error:#}")
                .contains("completed legacy scan scan-golden has no immutable snapshot"),
            "unexpected migration error: {error:#}"
        );
        let after = store_semantic_snapshot(&path)?;
        assert_eq!(after.version, 15);
        assert_eq!(after, before);
        Ok(())
    }

    #[test]
    fn malformed_preexisting_v15_runtime_ownership_is_rejected_without_mutation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v15-malformed-runtime-ownership.db");
        drop(Store::open(&path)?);
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             DROP TABLE runtime_import_operation_owners;
             CREATE TABLE runtime_import_operation_owners(operation_id TEXT);
             PRAGMA user_version=15;",
        )?;
        drop(connection);
        let before = store_semantic_snapshot(&path)?;

        for _ in 0..2 {
            let error = Store::open(&path)
                .err()
                .context("malformed v15 future ownership table must reject migration")?;
            assert!(format!("{error:#}").contains("forbidden future table object"));
            assert_eq!(store_semantic_snapshot(&path)?, before);
        }
        Ok(())
    }

    #[test]
    fn malformed_preexisting_v16_scan_staging_is_rejected_without_mutation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v16-malformed-scan-staging.db");
        drop(Store::open(&path)?);
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             CREATE TABLE scan_operation_staging(operation_id TEXT PRIMARY KEY);
             PRAGMA user_version=16;",
        )?;
        drop(connection);
        let before = store_semantic_snapshot(&path)?;

        for _ in 0..2 {
            let error = Store::open(&path)
                .err()
                .context("malformed v16 future staging table must reject migration")?;
            assert!(format!("{error:#}").contains("forbidden future table object"));
            assert_eq!(store_semantic_snapshot(&path)?, before);
        }
        Ok(())
    }

    #[test]
    fn p1a_v16_legacy_candidate_state_conflicts_roll_back_without_mutation() -> Result<()> {
        for (case, future_schema) in [
            (
                "malformed",
                "CREATE TABLE legacy_scan_operation_candidates(scan_id INTEGER PRIMARY KEY);",
            ),
            (
                "conflicting",
                "CREATE TABLE legacy_scan_operation_candidates(
                    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
                    migrated_status TEXT NOT NULL
                        CHECK(migrated_status IN ('staging', 'completed')),
                    migrated_mutation_count INTEGER NOT NULL
                        CHECK(migrated_mutation_count >= 0)
                 );",
            ),
        ] {
            let temp = tempfile::tempdir()?;
            let path = temp.path().join(format!("v16-{case}-legacy-candidates.db"));
            drop(Store::open(&path)?);
            let connection = Connection::open(&path)?;
            connection.execute_batch("DROP TABLE scan_operation_staging;")?;
            connection.execute_batch(future_schema)?;
            connection.execute_batch("PRAGMA user_version=16;")?;
            drop(connection);
            let before = store_semantic_snapshot(&path)?;

            for _ in 0..2 {
                let error = Store::open(&path).err().with_context(|| {
                    format!("{case} legacy candidate state must reject migration")
                })?;
                assert!(
                    format!("{error:#}").contains("forbidden future table object"),
                    "unexpected {case} migration error: {error:#}"
                );
                assert_eq!(store_semantic_snapshot(&path)?, before, "{case}");
            }
        }
        Ok(())
    }

    #[test]
    fn p1a_completed_historical_snapshot_is_untouched_by_sentinel_reconciliation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v16-completed-history.db");
        let mut store = Store::open(&path)?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let current_snapshot_id = store.current_snapshot_id()?.context("current snapshot")?;
        let current_snapshot = store.load_completed_snapshot(&current_snapshot_id)?;
        let completed_scan_id = current_snapshot.scan.id.clone();
        drop(store);

        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             PRAGMA user_version=16;",
        )?;
        drop(connection);

        let mut store = Store::open(&path)?;
        assert_eq!(
            store.connection.query_row(
                "SELECT COUNT(*) FROM scan_operation_staging
                  WHERE substr(operation_id, 1, length(?1))=?1",
                [LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX],
                |row| row.get::<_, u64>(0),
            )?,
            1
        );
        assert!(!store.reconcile_legacy_scan_operation_candidates()?);
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current_snapshot_id.as_str())
        );
        assert_eq!(
            store.load_completed_snapshot(&current_snapshot_id)?,
            current_snapshot
        );
        assert_eq!(
            store
                .scan(&completed_scan_id)?
                .context("completed scan")?
                .status,
            "completed"
        );
        assert_eq!(
            store.connection.query_row(
                "SELECT COUNT(*) FROM scan_operation_staging
                  WHERE substr(operation_id, 1, length(?1))=?1",
                [LEGACY_SCAN_OPERATION_CANDIDATE_PREFIX],
                |row| row.get::<_, u64>(0),
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn genuine_v16_store_migrates_to_exact_v17_staging_schema() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v16-genuine.db");
        drop(Store::open(&path)?);
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "DROP TABLE scan_operation_staging;
             PRAGMA user_version=16;",
        )?;
        drop(connection);

        let store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, STORE_SCHEMA_VERSION);
        validate_runtime_import_operation_ownership_schema_and_rows(&store.connection)?;
        validate_scan_operation_staging_schema_and_rows(&store.connection)?;
        validate_store_foreign_keys(&store.connection, STORE_SCHEMA_VERSION)?;
        Ok(())
    }

    #[test]
    fn explicit_garbage_collection_removes_only_unreferenced_terminal_attempts() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let current_id = store.current_snapshot_id()?.context("current snapshot")?;
        let current = store.load_completed_snapshot(&current_id)?;

        store.start_scan("failed-scan", Path::new("/fixture"), false)?;
        store.finish_scan("failed-scan", "cancelled", Some("cancelled"), false)?;
        let mut failed_audit = build_attempt_audit("failed-build");
        failed_audit["outcome"] = json!("failed");
        failed_audit["validated_output_digest"] = Value::Null;
        store.save_build_audit(&failed_audit)?;
        store.start_build_attempt("scan-golden", &failed_audit)?;
        store.finish_build_attempt("failed-build", "failed", Some("observer failed"), false)?;

        assert!(store.scan("failed-scan")?.is_some());
        assert!(store.build_attempt("failed-build")?.is_some());
        assert!(store.build_audit("failed-build")?.is_some());
        let report = store.garbage_collect_unreferenced_attempts()?;
        assert_eq!(
            report,
            GarbageCollectionReport {
                scan_attempts_deleted: 1,
                build_attempts_deleted: 1,
                build_audits_deleted: 1,
            }
        );
        assert!(store.scan("failed-scan")?.is_none());
        assert!(store.build_attempt("failed-build")?.is_none());
        assert!(store.build_audit("failed-build")?.is_none());
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current_id.as_str())
        );
        assert_eq!(store.load_completed_snapshot(&current_id)?, current);
        Ok(())
    }

    #[test]
    fn build_audit_round_trips_without_secret_environment_keys() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let audit = json!({
            "run_id":"build-1",
            "outcome":"completed",
            "started_at":"2026-07-22T00:00:00.000Z",
            "finished_at":"2026-07-22T00:00:01.000Z",
            "environment_keys":["CI","PATH"],
            "redacted_secret_key_count":1
        });
        store.save_build_audit(&audit)?;
        assert_eq!(store.build_audit("build-1")?.unwrap().audit, audit);

        let unsafe_audit = json!({
            "run_id":"build-2",
            "outcome":"failed",
            "started_at":"2026-07-22T00:00:00.000Z",
            "finished_at":"2026-07-22T00:00:01.000Z",
            "environment_keys":["API_TOKEN"]
        });
        assert!(store.save_build_audit(&unsafe_audit).is_err());
        Ok(())
    }

    #[test]
    fn completed_build_delta_unions_layers_without_overwriting_base_and_failed_delta_is_discarded()
    -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let base = store.load_snapshot("scan-golden")?;
        let base_snapshot_id = store.current_snapshot_id()?.context("base snapshot")?;
        let base_metadata = store
            .completed_snapshot(&base_snapshot_id)?
            .context("base snapshot metadata")?;
        assert_eq!(base_metadata.source_kind, "scan");
        assert_eq!(base_metadata.source_attempt_id, "scan-golden");
        assert_eq!(
            base_metadata.source_revision.as_deref(),
            Some("fixture-revision")
        );
        assert_eq!(base_metadata.profile_ids, ["web:production:server"]);
        assert!(store.verify_snapshot_integrity(&base_snapshot_id)?.valid);
        assert_eq!(base.profiles[0].source_revision.as_deref(), Some("fixture"));
        assert_eq!(base.edges.len(), 1);
        assert_eq!(base.edges[0].phase, "source");
        assert_node_page_matches_snapshot(&mut store, &base_snapshot_id, &base)?;

        let audit = build_attempt_audit("build-run-1");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let effective_input_id = canonical_effective_input_id(&base.profiles[0]);
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-run-1",
            false,
            "production",
            &effective_input_id,
        )))?;
        store.save_build_delta("build-run-1", &protocol)?;
        store.finish_build_attempt("build-run-1", "completed", None, true)?;

        let build_snapshot_id = store.current_snapshot_id()?.context("build snapshot")?;
        assert_ne!(build_snapshot_id, base_snapshot_id);
        let build_metadata = store
            .completed_snapshot(&build_snapshot_id)?
            .context("build snapshot metadata")?;
        assert_eq!(build_metadata.source_kind, "build");
        assert_eq!(build_metadata.source_attempt_id, "build-run-1");
        assert_eq!(
            build_metadata.parent_snapshot_id.as_deref(),
            Some(base_snapshot_id.as_str())
        );
        assert_eq!(
            build_metadata.profile_ids,
            ["web:build", "web:production:server"]
        );
        assert_eq!(store.load_completed_snapshot(&base_snapshot_id)?, base);
        assert!(store.verify_snapshot_integrity(&build_snapshot_id)?.valid);
        let union = store.load_snapshot("scan-golden")?;
        assert_eq!(store.load_completed_snapshot(&build_snapshot_id)?, union);
        assert_node_page_matches_snapshot(&mut store, &build_snapshot_id, &union)?;
        assert_eq!(union.edges.len(), 2);
        let doctor_summary = store.scan_attempt_summary("scan-golden")?;
        let mut expected_profiles_by_language = BTreeMap::new();
        for profile in &union.profiles {
            *expected_profiles_by_language
                .entry(profile.language.clone())
                .or_default() += 1;
        }
        assert!(doctor_summary.scan.project_code_executed);
        assert_eq!(doctor_summary.coverage, union.coverage);
        assert_eq!(
            doctor_summary.profile_count,
            u64::try_from(union.profiles.len())?
        );
        assert_eq!(
            doctor_summary.profiles_by_language,
            expected_profiles_by_language
        );
        assert_eq!(
            doctor_summary.package_instance_count,
            u64::try_from(
                union
                    .nodes
                    .iter()
                    .filter(|node| node.kind == "package_instance")
                    .count()
            )?
        );
        assert_eq!(
            doctor_summary.diagnostics.total,
            u64::try_from(union.diagnostics.len())?
        );
        assert!(
            doctor_summary
                .diagnostics
                .groups
                .iter()
                .any(|group| group.code == "build-observed" && group.count == 1)
        );
        assert!(
            !serde_json::to_string(&doctor_summary)?.contains("must-not-appear-in-doctor-summary")
        );
        assert_eq!(
            union
                .edges
                .iter()
                .map(|edge| edge.phase.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["build", "source"])
        );
        assert_eq!(union.nodes, base.nodes, "base node identity must be reused");
        assert!(
            union
                .coverage
                .completeness
                .contains(&"build-observed".to_owned())
        );
        assert!(union.scan.project_code_executed);
        assert_eq!(union.profile_matrix.entries.len(), 1);
        let matrix_entry = &union.profile_matrix.entries[0];
        assert_eq!(
            matrix_entry.profile_ids,
            ["web:build", "web:production:server"]
        );
        assert_eq!(matrix_entry.parent_profile_ids, ["web:production:server"]);
        assert_eq!(matrix_entry.phases, ["build", "static"]);
        assert_eq!(
            matrix_entry.selection_reasons,
            ["direct-effective-input", "parent-effective-input"]
        );
        assert_eq!(matrix_entry.phase_coverage["static"].sites, 1);
        assert_eq!(matrix_entry.phase_coverage["static"].edges, 1);
        assert_eq!(matrix_entry.phase_coverage["build"].sites, 1);
        assert_eq!(matrix_entry.phase_coverage["build"].edges, 1);
        assert_eq!(union.profile_matrix.correlations.len(), 1);
        let correlation = &union.profile_matrix.correlations[0];
        assert_eq!(correlation.status, "matched");
        assert!(correlation.difference_reasons.is_empty());
        assert_eq!(
            correlation.conditions_by_phase["static"], correlation.conditions_by_phase["build"],
            "canonical condition union must deduplicate reordered conditions"
        );
        assert_eq!(
            correlation.condition_union,
            correlation.conditions_by_phase["static"]
        );
        assert_eq!(union.profile_matrix.difference_counts["matched"], 1);
        assert_eq!(union.profile_matrix.difference_counts["conflict"], 0);
        assert_eq!(
            store.current_build_attempt_id("scan-golden")?.as_deref(),
            Some("build-run-1")
        );
        assert_eq!(store.load_snapshot("scan-golden")?, union);

        let failed_audit = build_attempt_audit("build-run-2");
        store.save_build_audit(&failed_audit)?;
        store.start_build_attempt("scan-golden", &failed_audit)?;
        let failed_protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-run-2",
            true,
            "production",
            &effective_input_id,
        )))?;
        assert!(
            store
                .save_build_delta("build-run-2", &failed_protocol)
                .is_err(),
            "a conflicting later build layer must fail before staging"
        );
        store.finish_build_attempt(
            "build-run-2",
            "security_failed",
            Some("build-evidence-conflicts-with-existing-layer"),
            false,
        )?;
        let retained = store.load_snapshot("scan-golden")?;
        assert_eq!(
            retained, union,
            "failed attempt must not replace current union"
        );
        let retained_delta: Option<String> = store.connection.query_row(
            "SELECT delta_json FROM build_attempts WHERE id='build-run-2'",
            [],
            |row| row.get(0),
        )?;
        assert!(retained_delta.is_none());
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(build_snapshot_id.as_str())
        );
        assert_eq!(store.snapshot_id_for_source("build", "build-run-2")?, None);

        let mut supervisor_failure = build_attempt_audit("build-run-supervisor-failed");
        supervisor_failure["outcome"] = json!("timed_out");
        supervisor_failure["validated_output_digest"] = Value::Null;
        store.save_build_audit(&supervisor_failure)?;
        store.start_build_attempt("scan-golden", &supervisor_failure)?;
        store.finish_build_attempt(
            "build-run-supervisor-failed",
            "timed_out",
            Some("build-timeout"),
            false,
        )?;
        assert_eq!(
            store
                .build_attempt("build-run-supervisor-failed")?
                .unwrap()
                .status,
            "timed_out"
        );
        assert_eq!(
            store.current_build_attempt_id("scan-golden")?.as_deref(),
            Some("build-run-1")
        );
        Ok(())
    }

    fn golden_scan_cache_keys() -> (CacheKey, CacheKey) {
        let syntax = CacheKey::new(
            CacheLayer::Syntax,
            BTreeMap::from([("input".to_owned(), "sha256:source".to_owned())]),
        );
        let semantic = CacheKey::new(
            CacheLayer::Semantic,
            BTreeMap::from([("syntax_key".to_owned(), syntax.key.clone())]),
        );
        (syntax, semantic)
    }

    fn ingest_golden_scan(store: &mut Store, scan_id: &str) -> Result<String> {
        let protocol =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson")
                .replace("scan-golden", scan_id);
        ingest_protocol_fixture(store, &protocol)?;
        store
            .snapshot_id_for_source("scan", scan_id)?
            .context("golden snapshot")
    }

    fn promote_golden_build(store: &mut Store, scan_id: &str) -> Result<()> {
        let audit = build_attempt_audit("build-run");
        store.save_build_audit(&audit)?;
        store.start_build_attempt(scan_id, &audit)?;
        let effective_input =
            canonical_effective_input_id(&store.load_snapshot(scan_id)?.profiles[0]);
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-run",
            false,
            "production",
            &effective_input,
        )))?;
        store.save_build_delta("build-run", &protocol)?;
        store.finish_build_attempt("build-run", "completed", None, true)?;
        assert!(
            store
                .scan_attempt_summary(scan_id)?
                .scan
                .project_code_executed,
            "build 層が見えない fixture では取り違えを検出できない"
        );
        Ok(())
    }

    /// `snapshot` のキャッシュに同じ root の `rescan` を当て、別名にする。
    fn rescan_golden_from_cache(store: &mut Store, snapshot: &str) -> Result<()> {
        let owner = store
            .completed_snapshot(snapshot)?
            .context("cached snapshot")?
            .scan_id;
        let root = store.scan(&owner)?.context("owner scan")?.root;
        let (syntax, semantic) = golden_scan_cache_keys();
        store.store_snapshot_cache(&syntax, snapshot, Some(&owner), None)?;
        store.store_snapshot_cache(&semantic, snapshot, Some(&owner), None)?;
        store.start_scan("rescan", Path::new(&root), false)?;
        let hit = store
            .lookup_scan_cache(&syntax, &semantic, "rescan")?
            .context("cache hit")?;
        store.promote_validated_scan_cache_hit("rescan", &hit)?;
        assert_eq!(store.current_snapshot_id()?.as_deref(), Some(snapshot));
        Ok(())
    }

    /// `doctor` の要約は、同じ試行の詳細表示と同じ層だけを数える。
    fn assert_rescan_summary_matches_details(store: &Store) -> Result<()> {
        let details = store.load_snapshot("rescan")?;
        let summary = store.scan_attempt_summary("rescan")?;
        assert_eq!(summary.scan.id, "rescan");
        assert!(!details.scan.project_code_executed);
        assert!(!summary.scan.project_code_executed);
        assert_eq!(summary.coverage, details.coverage);
        assert_eq!(
            usize::try_from(summary.profile_count)?,
            details.profiles.len()
        );
        let packages = details
            .nodes
            .iter()
            .filter(|node| node.kind == "package_instance")
            .count();
        assert_eq!(usize::try_from(summary.package_instance_count)?, packages);
        let diagnostics = details
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.properties.get("profile_matrix_schema").is_none())
            .count();
        assert_eq!(usize::try_from(summary.diagnostics.total)?, diagnostics);
        assert_eq!(
            summary
                .file_coverage
                .iter()
                .map(|record| record.files)
                .sum::<u64>(),
            u64::try_from(details.file_coverage.len())?
        );
        assert_eq!(
            summary
                .adapter_logs
                .iter()
                .map(|log| (log.adapter.as_str(), log.stderr_bytes, log.truncated))
                .collect::<Vec<_>>(),
            details
                .adapter_logs
                .iter()
                .map(|log| (log.adapter.as_str(), log.stderr.len() as u64, log.truncated))
                .collect::<Vec<_>>()
        );
        // 要約のための一時表を残さず、続けて読んでも同じ結果になる。
        assert!(store.connection.is_autocommit());
        assert_eq!(store.scan_attempt_summary("rescan")?, summary);
        let shadows: i64 =
            store
                .connection
                .query_row("SELECT COUNT(*) FROM temp.sqlite_master", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(shadows, 0);
        Ok(())
    }

    /// ファイル 1 件の内容だけを変える semantic no-op を current に重ねる。
    fn commit_golden_noop(store: &mut Store, scan_id: &str, digit: &str) -> Result<String> {
        use depgraph_protocol::{
            CommonFields, DELTA_CONTRACT_VERSION, DeltaCompleted, DeltaEvent, DeltaNodeUpsert,
            DeltaScope, DeltaStarted, DeltaValidator, build_delta_stable_id, delta_graph_digest,
        };
        const PATH: &str = "src/noop.ts";
        let parent = store.current_snapshot_id()?.context("no-op base")?;
        let base = store
            .semantic_noop_delta_base(&parent, PATH)?
            .context("no-op projection")?;
        let mut node = base.nodes.values().next().context("file node")?.clone();
        node.properties.insert(
            "content_hash".to_owned(),
            json!(format!("sha256:{}", digit.repeat(64))),
        );
        let mut result = base.clone();
        result.nodes.insert(node.id.clone(), node.clone());
        let common = |seq| CommonFields {
            protocol_version: "1.0".to_owned(),
            scan_id: scan_id.to_owned(),
            adapter: "web".to_owned(),
            adapter_version: "1.0.0".to_owned(),
            seq,
        };
        let scope = DeltaScope {
            paths: vec![PATH.to_owned()],
            package_locators: Vec::new(),
            profile_ids: Vec::new(),
            artifact_node_ids: Vec::new(),
            adapters: vec!["web".to_owned()],
        };
        let upsert = DeltaEvent::NodeUpsert(DeltaNodeUpsert {
            common: common(2),
            node,
        });
        let version = DELTA_CONTRACT_VERSION.to_owned();
        let delta_id =
            build_delta_stable_id(&base.snapshot_id, &base.graph_digest, &scope, [&upsert])?;
        let mut validator = DeltaValidator::new(base.clone())?;
        for event in [
            DeltaEvent::DeltaStarted(DeltaStarted {
                common: common(1),
                delta_contract_version: version.clone(),
                delta_id: delta_id.clone(),
                base_snapshot_id: base.snapshot_id.clone(),
                base_graph_digest: base.graph_digest.clone(),
                scope,
            }),
            upsert,
            DeltaEvent::DeltaCompleted(DeltaCompleted {
                common: common(3),
                delta_contract_version: version,
                delta_id,
                mutation_count: 1,
                result_graph_digest: delta_graph_digest(&result),
            }),
        ] {
            validator.push(event)?;
        }
        let provenance = ScanHealthProvenance {
            policy_config_digest: format!("policy-config:sha256:{}", "0".repeat(64)),
            analyzer_version: "health-analyzer-v1".to_owned(),
            finding_contract_version: "health-finding-v1".to_owned(),
        };
        store.commit_semantic_noop_delta(
            scan_id,
            Path::new("/fixture"),
            false,
            &parent,
            Some("fixture-revision"),
            &provenance,
            &validator.finish()?,
            &format!("{scan_id} log"),
            true,
        )
    }

    /// 行を持つスキャンに no-op overlay を 2 段重ね、下から順に
    /// `[base, first, top]` のスナップショット ID を返す。
    fn stacked_golden_noops() -> Result<(Store, [String; 3])> {
        let mut store = Store::open_in_memory()?;
        let mut lines =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson")
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<std::result::Result<Vec<_>, _>>()?;
        let started = lines.first().context("scan start")?.clone();
        let completed = lines.len() - 1;
        let mut node = json!({"event": "node_upsert", "node": {
            "id": depgraph_protocol::stable_id_from_value("file", &json!("src/noop.ts")),
            "kind": "file",
            "locator": "file:src/noop.ts",
            "display_name": "src/noop.ts",
            "properties": {
                "path": "src/noop.ts",
                "analysis_hash": format!("sha256:{}", "1".repeat(64)),
                "content_hash": format!("sha256:{}", "2".repeat(64)),
            }
        }});
        for field in ["protocol_version", "scan_id", "adapter", "adapter_version"] {
            node[field] = started[field].clone();
        }
        lines.insert(completed, node);
        for (index, line) in lines.iter_mut().enumerate() {
            line["seq"] = json!(index + 1);
        }
        let fixture = lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let scan_id = stage_protocol_fixture(&mut store, &fixture, Some("fixture-revision"))?;
        store.save_adapter_log(&scan_id, "rust", "kept base log", false)?;
        store.save_adapter_log(&scan_id, "web", "replaced base log", false)?;
        store.finish_scan(&scan_id, "completed", None, true)?;
        let base = store.current_snapshot_id()?.context("no-op base")?;

        let first = commit_golden_noop(&mut store, "noop-first", "3")?;
        let top = commit_golden_noop(&mut store, "noop-second", "4")?;
        Ok((store, [base, first, top]))
    }

    /// 循環をたどり続ける実装でもテストが終わるよう、期限後は SQLite を中断する。
    fn interrupt_if_stuck<T>(store: &Store, read: impl FnOnce() -> T) -> T {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let interrupt = store.connection.get_interrupt_handle();
        let (finished, watch) = channel::<()>();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut wait = std::time::Duration::from_secs(3);
                while watch.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                    interrupt.interrupt();
                    wait = std::time::Duration::from_millis(1);
                }
            });
            let result = read();
            drop(finished);
            result
        })
    }

    fn set_snapshot_parent(store: &Store, snapshot: &str, parent: &str) -> Result<()> {
        let changed = store.connection.execute(
            "UPDATE completed_snapshots SET parent_snapshot_id=?2 WHERE id=?1",
            params![snapshot, parent],
        )?;
        assert_eq!(changed, 1);
        Ok(())
    }

    fn assert_overlay_cycle_is_rejected(store: &Store, snapshot: &str) -> Result<()> {
        const MESSAGE: &str = "completed snapshot parent cycle detected while resolving";
        let record =
            load_completed_snapshot_record(&store.connection, snapshot)?.context("overlay")?;
        let resolved = interrupt_if_stuck(store, || {
            cache::resolve_semantic_noop_base(&store.connection, record)
        });
        let error = resolved.expect_err("循環した overlay を解決できてしまった");
        assert!(format!("{error:#}").contains(MESSAGE), "{error:#}");

        let summary = interrupt_if_stuck(store, || store.scan_attempt_summary("rescan"));
        let error = summary.expect_err("循環した overlay を要約できてしまった");
        assert!(format!("{error:#}").contains(MESSAGE), "{error:#}");
        assert!(store.connection.is_autocommit());
        Ok(())
    }

    #[test]
    fn cached_rescan_summary_rejects_a_self_referencing_overlay() -> Result<()> {
        let (mut store, [_, _, top]) = stacked_golden_noops()?;
        rescan_golden_from_cache(&mut store, &top)?;
        set_snapshot_parent(&store, &top, &top)?;
        assert_overlay_cycle_is_rejected(&store, &top)
    }

    #[test]
    fn cached_rescan_summary_rejects_a_two_overlay_cycle() -> Result<()> {
        let (mut store, [_, first, top]) = stacked_golden_noops()?;
        rescan_golden_from_cache(&mut store, &top)?;
        set_snapshot_parent(&store, &first, &top)?;
        assert_overlay_cycle_is_rejected(&store, &top)
    }

    /// 行を持つ base の親は要約に使わないので、壊れていても結果は変わらない。
    #[test]
    fn cached_rescan_summary_does_not_follow_the_parent_of_its_base() -> Result<()> {
        let (mut store, [base, _, top]) = stacked_golden_noops()?;
        rescan_golden_from_cache(&mut store, &top)?;
        let expected = store.scan_attempt_summary("rescan")?;
        set_snapshot_parent(&store, &base, &base)?;
        let summary = interrupt_if_stuck(&store, || store.scan_attempt_summary("rescan"))?;
        assert_eq!(summary, expected);
        Ok(())
    }

    #[test]
    fn cached_rescan_summary_follows_stacked_semantic_noop_overlays() -> Result<()> {
        let (mut store, [_, _, top]) = stacked_golden_noops()?;
        rescan_golden_from_cache(&mut store, &top)?;
        let details = store.load_snapshot("rescan")?;
        assert!(details.coverage.files_analyzed > 0);
        assert_eq!(
            details
                .adapter_logs
                .iter()
                .map(|log| log.stderr.as_str())
                .collect::<Vec<_>>(),
            ["kept base log", "noop-second log"]
        );
        assert_rescan_summary_matches_details(&store)
    }

    #[test]
    fn cached_rescan_summary_ignores_a_build_layer_from_the_same_millisecond() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let base = ingest_golden_scan(&mut store, "scan-golden")?;
        promote_golden_build(&mut store, "scan-golden")?;
        rescan_golden_from_cache(&mut store, &base)?;
        store.connection.execute_batch(
            "UPDATE snapshot_sources SET promoted_at='2026-01-01T00:00:00.000Z';
             UPDATE completed_snapshots SET created_at='2026-01-01T00:00:00.000Z';",
        )?;
        assert_rescan_summary_matches_details(&store)
    }

    #[test]
    fn cached_rescan_summary_ignores_an_unpromoted_runtime_layer() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let base = ingest_golden_scan(&mut store, "scan-golden")?;
        rescan_golden_from_cache(&mut store, &base)?;
        let delta = retention::tests::build_runtime_delta(&store, &base, "late", "1")?;
        // 取り込みの前に current が移ると、runtime 層は記録だけされて昇格しない。
        store.start_scan("foreign", Path::new("/foreign"), false)?;
        for event in empty_scan_events("foreign") {
            store.ingest_event(&event)?;
        }
        store.finish_scan("foreign", "completed", None, true)?;
        let current = store.current_snapshot_id()?;
        let imported = store.import_runtime_session(&base, delta)?;
        assert_eq!(store.current_snapshot_id()?, current);
        assert_ne!(current.as_deref(), Some(imported.snapshot_id.as_str()));
        store.connection.execute(
            "UPDATE snapshot_sources SET promoted_at='2999-01-01T00:00:00.000Z'
              WHERE source_kind='runtime'",
            [],
        )?;
        assert!(
            store
                .scan_attempt_summary("scan-golden")?
                .scan
                .project_code_executed,
            "runtime 層が見えない fixture では取り違えを検出できない"
        );
        assert_rescan_summary_matches_details(&store)
    }

    #[test]
    fn cached_rescan_summary_ignores_build_layers_of_ancestor_scans() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_golden_scan(&mut store, "scan-golden")?;
        promote_golden_build(&mut store, "scan-golden")?;
        let built = store.current_snapshot_id()?;
        let child = ingest_golden_scan(&mut store, "scan-child")?;
        let record = store.completed_snapshot(&child)?.context("child")?;
        assert_eq!(record.parent_snapshot_id, built);
        rescan_golden_from_cache(&mut store, &child)?;
        assert_rescan_summary_matches_details(&store)
    }

    #[test]
    fn build_cache_hit_validates_base_audit_and_payload_and_replaces_corrupt_entries() -> Result<()>
    {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let base_snapshot_id = store.current_snapshot_id()?.context("base snapshot")?;
        let audit = build_attempt_audit("build-cache-run");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let effective_input_id =
            canonical_effective_input_id(&store.load_snapshot("scan-golden")?.profiles[0]);
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-cache-run",
            false,
            "production",
            &effective_input_id,
        )))?;
        store.save_build_delta("build-cache-run", &protocol)?;
        store.finish_build_attempt("build-cache-run", "completed", None, true)?;
        let build_snapshot_id = store.current_snapshot_id()?.context("build snapshot")?;
        let key = CacheKey::new(
            CacheLayer::Build,
            BTreeMap::from([
                ("base_snapshot".to_owned(), base_snapshot_id),
                ("source".to_owned(), "sha256:source".to_owned()),
            ]),
        );
        assert_eq!(
            store
                .store_snapshot_cache(&key, &build_snapshot_id, None, Some("build-cache-run"),)?
                .outcome,
            "stored"
        );
        let hit = store.lookup_build_cache(&key)?;
        assert_eq!(hit.result.outcome, "hit");
        assert_eq!(hit.result.reason, "validated");
        assert_eq!(
            hit.audit.as_ref().context("cached audit")?["run_id"],
            "build-cache-run"
        );
        let publish_error = store
            .publish_validated_build_cache_hit_with_precommit(&hit, || {
                anyhow::bail!("source changed")
            })
            .unwrap_err();
        assert!(
            publish_error
                .to_string()
                .contains("pre-commit validation failed")
        );
        assert!(
            !store
                .recent_cache_events(20)?
                .iter()
                .any(|event| event.layer == CacheLayer::Build && event.outcome == "hit")
        );
        store.publish_validated_build_cache_hit_with_precommit(&hit, || Ok(()))?;
        assert!(
            store
                .recent_cache_events(20)?
                .iter()
                .any(|event| event.layer == CacheLayer::Build
                    && event.outcome == "hit"
                    && event.reason == "validated")
        );

        store.connection.execute(
            "UPDATE build_cache SET payload_digest='cache-payload-reference:sha256:broken' WHERE key=?1",
            [&key.key],
        )?;
        let rejected = store.lookup_build_cache(&key)?;
        assert_eq!(rejected.result.outcome, "reject");
        assert_eq!(rejected.result.reason, "payload-integrity-failed");

        assert_eq!(
            store
                .store_snapshot_cache(&key, &build_snapshot_id, None, Some("build-cache-run"),)?
                .outcome,
            "stored"
        );
        assert_eq!(store.lookup_build_cache(&key)?.result.outcome, "hit");

        let mut stale_dimensions = key.dimensions.clone();
        stale_dimensions.insert("source".to_owned(), "sha256:changed".to_owned());
        let stale = CacheKey::new(CacheLayer::Build, stale_dimensions);
        let miss = store.lookup_build_cache(&stale)?;
        assert_eq!(miss.result.outcome, "miss");
        assert_eq!(miss.result.reason, "not-found");
        Ok(())
    }

    #[test]
    fn compiler_precise_cache_promotes_a_new_attempt_atomically_and_rejects_tampering() -> Result<()>
    {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let base_snapshot_id = store.current_snapshot_id()?.context("safe snapshot")?;
        let effective_input_id =
            canonical_effective_input_id(&store.load_snapshot("scan-golden")?.profiles[0]);
        let mut cold_audit = build_attempt_audit("compiler-cold");
        cold_audit["command_program"] = json!("cargo");
        cold_audit["logical_cwd"] = json!(".");
        cold_audit["source_root_digest"] = json!("e".repeat(64));
        cold_audit["network_policy"] = json!("deny");
        store.save_build_audit(&cold_audit)?;
        store.start_build_attempt_at_base_snapshot(
            "scan-golden",
            &base_snapshot_id,
            &cold_audit,
        )?;
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "compiler-cold",
            false,
            "production",
            &effective_input_id,
        )))?;
        store.save_build_delta("compiler-cold", &protocol)?;
        store.finish_build_attempt("compiler-cold", "completed", None, true)?;
        let cold_snapshot_id = store.current_snapshot_id()?.context("cold snapshot")?;
        let key = CacheKey::new(
            CacheLayer::CompilerPrecise,
            BTreeMap::from([
                ("base_snapshot".to_owned(), base_snapshot_id.clone()),
                ("source".to_owned(), "sha256:compiler-input".to_owned()),
            ]),
        );
        let evidence = json!({
            "effective_input_identity":key.key,
            "base_snapshot_id":base_snapshot_id,
            "validated_output_digest":"d".repeat(64),
        });
        assert_eq!(
            store
                .store_compiler_precise_cache(&key, "compiler-cold", &evidence)?
                .outcome,
            "stored"
        );
        let hit = store.lookup_compiler_precise_cache(&key)?;
        assert_eq!(hit.result.outcome, "hit");

        let mut warm_audit = cold_audit.clone();
        warm_audit["run_id"] = json!("compiler-warm");
        warm_audit["started_at"] = json!("2026-07-22T00:00:02.000Z");
        warm_audit["finished_at"] = json!("2026-07-22T00:00:02.000Z");
        assert!(
            store
                .promote_validated_compiler_precise_cache_hit_with_precommit(
                    &hit,
                    "scan-golden",
                    &warm_audit,
                    || anyhow::bail!("input changed"),
                )
                .is_err()
        );
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(cold_snapshot_id.as_str())
        );
        assert!(store.build_attempt("compiler-warm")?.is_none());

        let warm_snapshot_id = store.promote_validated_compiler_precise_cache_hit_with_precommit(
            &hit,
            "scan-golden",
            &warm_audit,
            || Ok(()),
        )?;
        assert_ne!(warm_snapshot_id, cold_snapshot_id);
        assert_eq!(
            store.current_build_attempt_id("scan-golden")?.as_deref(),
            Some("compiler-warm")
        );
        assert!(
            store
                .recent_cache_events(20)?
                .iter()
                .any(|event| event.layer == CacheLayer::CompilerPrecise
                    && event.outcome == "hit"
                    && event.reason == "validated")
        );

        store.connection.execute(
            "UPDATE compiler_precise_cache SET payload_digest='tampered' WHERE key=?1",
            [&key.key],
        )?;
        let rejected = store.lookup_compiler_precise_cache(&key)?;
        assert_eq!(rejected.result.outcome, "reject");
        assert_eq!(rejected.result.reason, "corrupt");
        assert_eq!(
            store
                .store_compiler_precise_cache(&key, "compiler-cold", &evidence)?
                .outcome,
            "stored"
        );
        assert_eq!(
            store.lookup_compiler_precise_cache(&key)?.result.outcome,
            "hit"
        );
        store.connection.execute(
            "UPDATE compiler_precise_cache SET payload_json='{' WHERE key=?1",
            [&key.key],
        )?;
        let malformed = store.lookup_compiler_precise_cache(&key)?;
        assert_eq!(malformed.result.outcome, "reject");
        assert_eq!(malformed.result.reason, "corrupt");
        assert_eq!(
            store
                .store_compiler_precise_cache(&key, "compiler-cold", &evidence)?
                .outcome,
            "stored"
        );
        assert_eq!(
            store.lookup_compiler_precise_cache(&key)?.result.outcome,
            "hit"
        );

        for ordinal in 0..=COMPILER_PRECISE_CACHE_MAX_ENTRIES {
            let bounded = CacheKey::new(
                CacheLayer::CompilerPrecise,
                BTreeMap::from([
                    ("base_snapshot".to_owned(), base_snapshot_id.clone()),
                    (
                        "source".to_owned(),
                        format!("sha256:compiler-input-{ordinal:02}"),
                    ),
                ]),
            );
            store.store_compiler_precise_cache(
                &bounded,
                "compiler-cold",
                &json!({
                    "effective_input_identity":bounded.key,
                    "base_snapshot_id":base_snapshot_id,
                    "validated_output_digest":"d".repeat(64),
                }),
            )?;
        }
        assert_eq!(
            store.cache_entry_counts()?.compiler_precise,
            COMPILER_PRECISE_CACHE_MAX_ENTRIES as u64
        );
        assert!(store.verify_snapshot_integrity(&cold_snapshot_id)?.valid);
        assert!(store.verify_snapshot_integrity(&warm_snapshot_id)?.valid);
        Ok(())
    }

    #[test]
    fn build_target_conflict_keeps_both_layers_and_emits_provenance_diagnostic() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let audit = build_attempt_audit("build-run-conflict");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-run-conflict",
            true,
            "production",
            &canonical_effective_input_id(&store.load_snapshot("scan-golden")?.profiles[0]),
        )))?;
        store.save_build_delta("build-run-conflict", &protocol)?;
        store.finish_build_attempt("build-run-conflict", "completed", None, true)?;

        let snapshot = store.load_snapshot("scan-golden")?;
        assert_eq!(snapshot.edges.len(), 2);
        let conflict = snapshot
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "BUILD_EVIDENCE_CONFLICT")
            .expect("conflict diagnostic");
        assert_eq!(conflict.properties["build_run_id"], "build-run-conflict");
        assert_eq!(
            conflict.properties["profile_matrix_schema"],
            "profile-matrix-v1"
        );
        let correlation = snapshot
            .profile_matrix
            .correlations
            .iter()
            .find(|correlation| correlation.status == "conflict")
            .expect("conflicting correlation");
        assert_eq!(correlation.difference_reasons, ["target_mismatch"]);
        assert_eq!(
            correlation.targets_by_phase["static"],
            ["file:sha256:target"]
        );
        assert_eq!(
            correlation.targets_by_phase["build"],
            ["file:sha256:source"]
        );
        let kinds = snapshot
            .evidence
            .iter()
            .filter(|evidence| {
                evidence.owner_type == "diagnostic" && evidence.owner_id == conflict.id
            })
            .map(|evidence| evidence.kind.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(kinds, BTreeSet::from(["build", "source"]));
        Ok(())
    }

    #[test]
    fn build_condition_conflict_preserves_both_conditions_and_evidence() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let effective_input_id =
            canonical_effective_input_id(&store.load_snapshot("scan-golden")?.profiles[0]);
        let audit = build_attempt_audit("build-run-condition-conflict");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-run-condition-conflict",
            false,
            "development",
            &effective_input_id,
        )))?;
        store.save_build_delta("build-run-condition-conflict", &protocol)?;
        store.finish_build_attempt("build-run-condition-conflict", "completed", None, true)?;

        let snapshot = store.load_snapshot("scan-golden")?;
        let correlation = snapshot
            .profile_matrix
            .correlations
            .iter()
            .find(|correlation| correlation.status == "conflict")
            .context("condition conflict correlation")?;
        assert_eq!(correlation.difference_reasons, ["condition_mismatch"]);
        assert_ne!(
            correlation.conditions_by_phase["static"],
            correlation.conditions_by_phase["build"]
        );
        assert_eq!(
            correlation.condition_union["op"], "any",
            "both canonical conditions must remain queryable"
        );
        let diagnostic_id = correlation
            .diagnostic_id
            .as_deref()
            .context("condition conflict diagnostic")?;
        let kinds = snapshot
            .evidence
            .iter()
            .filter(|evidence| {
                evidence.owner_type == "diagnostic" && evidence.owner_id == diagnostic_id
            })
            .map(|evidence| evidence.kind.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(kinds, BTreeSet::from(["build", "source"]));
        Ok(())
    }

    #[test]
    fn repeated_build_of_same_effective_input_keeps_profile_and_graph_identity() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let effective_input_id =
            canonical_effective_input_id(&store.load_snapshot("scan-golden")?.profiles[0]);
        let mut first_identity = None;

        for run_id in ["build-run-repeat-1", "build-run-repeat-2"] {
            let audit = build_attempt_audit(run_id);
            store.save_build_audit(&audit)?;
            store.start_build_attempt("scan-golden", &audit)?;
            let protocol = validate_build_ndjson(Cursor::new(build_protocol(
                run_id,
                false,
                "production",
                &effective_input_id,
            )))?;
            store.save_build_delta(run_id, &protocol)?;
            store.finish_build_attempt(run_id, "completed", None, true)?;

            let snapshot = store.load_snapshot("scan-golden")?;
            let identity = json!({
                "profiles": snapshot.profiles.iter().map(|item| &item.id).collect::<Vec<_>>(),
                "nodes": snapshot.nodes.iter().map(|item| &item.id).collect::<Vec<_>>(),
                "sites": snapshot.sites.iter().map(|item| &item.id).collect::<Vec<_>>(),
                "edges": snapshot.edges.iter().map(|item| &item.id).collect::<Vec<_>>(),
                "effective_profiles": snapshot.profile_matrix.entries.iter().map(|item| &item.id).collect::<Vec<_>>(),
                "correlations": snapshot.profile_matrix.correlations.iter().map(|item| &item.id).collect::<Vec<_>>(),
            });
            if let Some(first_identity) = &first_identity {
                assert_eq!(&identity, first_identity);
            } else {
                first_identity = Some(identity);
            }
        }
        Ok(())
    }

    #[test]
    fn build_delta_rejects_forged_effective_input_identity() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let mut root = store.load_snapshot("scan-golden")?.profiles[0].clone();
        let canonical = canonical_effective_input_id(&root);
        root.properties["effective_input_id"] =
            json!(format!("effective-input:sha256:{}", "f".repeat(64)));
        assert_eq!(
            canonical_effective_input_id(&root),
            canonical,
            "a root profile cannot self-declare a different effective identity"
        );

        let run_id = "build-run-forged-effective-input";
        let audit = build_attempt_audit(run_id);
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let forged = format!("effective-input:sha256:{}", "f".repeat(64));
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            run_id,
            false,
            "production",
            &forged,
        )))?;
        let error = store
            .save_build_delta(run_id, &protocol)
            .unwrap_err()
            .to_string();
        assert!(error.contains("effective parent contract is invalid"));
        let delta: Option<String> = store.connection.query_row(
            "SELECT delta_json FROM build_attempts WHERE id=?1",
            [run_id],
            |row| row.get(0),
        )?;
        assert!(delta.is_none());
        Ok(())
    }

    fn ingest_protocol_fixture(store: &mut Store, fixture: &str) -> Result<()> {
        let scan_id = stage_protocol_fixture(store, fixture, Some("fixture-revision"))?;
        store.finish_scan(&scan_id, "completed", None, true)?;
        Ok(())
    }

    fn stage_protocol_fixture(
        store: &mut Store,
        fixture: &str,
        source_revision: Option<&str>,
    ) -> Result<String> {
        let first: Value = serde_json::from_str(fixture.lines().next().context("fixture")?)?;
        let scan_id = required_str(&first, "scan_id")?.to_owned();
        store.start_scan_with_revision(&scan_id, Path::new("/fixture"), false, source_revision)?;
        let mut events = fixture
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        events.sort_by_key(|event| (event["event"] == "edge_upsert") as u8);
        for event in events {
            store.ingest_event(&event)?;
        }
        Ok(scan_id)
    }

    fn stage_protocol_fixture_with_scan_id(
        store: &mut Store,
        fixture: &str,
        scan_id: &str,
        source_revision: Option<&str>,
    ) -> Result<()> {
        store.start_scan_with_revision(scan_id, Path::new("/fixture"), false, source_revision)?;
        let mut events = fixture
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for event in &mut events {
            event["scan_id"] = json!(scan_id);
        }
        events.sort_by_key(|event| (event["event"] == "edge_upsert") as u8);
        for event in events {
            store.ingest_event(&event)?;
        }
        Ok(())
    }

    fn analysis_identity_row(
        scan_id: &str,
        context_fingerprint: &str,
        reused: bool,
    ) -> AnalysisUnitLedgerRecord {
        AnalysisUnitLedgerRecord {
            scan_id: scan_id.to_owned(),
            contract_version: "depgraph-analysis-unit-v2".to_owned(),
            unit_id: "unit".to_owned(),
            adapter: "web".to_owned(),
            unit_root: "/fixture".to_owned(),
            stage: "syntax".to_owned(),
            chunk_id: String::new(),
            chunk_index: None,
            chunk_count: None,
            status: "completed".to_owned(),
            reused,
            source_paths: vec!["src/index.ts".to_owned()],
            context_paths: vec!["src/index.ts".to_owned()],
            auxiliary_paths: Vec::new(),
            context_fingerprint: Some(context_fingerprint.to_owned()),
            input_fingerprint: Some("input-fingerprint".to_owned()),
            dependency_ids: Vec::new(),
            unknown_dependencies: false,
            error: None,
        }
    }

    fn downgrade_completed_store_to_v17(path: &Path) -> Result<String> {
        let snapshot_id = {
            let mut store = Store::open(path)?;
            ingest_protocol_fixture(
                &mut store,
                include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            )?;
            store.current_snapshot_id()?.context("legacy snapshot")?
        };
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "DROP TABLE completed_snapshot_seals;
             ALTER TABLE scans DROP COLUMN health_policy_config_digest;
             ALTER TABLE scans DROP COLUMN health_analyzer_version;
             ALTER TABLE scans DROP COLUMN health_finding_contract_version;
             CREATE TABLE completed_snapshot_seals (
                 snapshot_id TEXT PRIMARY KEY
                     REFERENCES completed_snapshots(id) ON DELETE CASCADE,
                 seal_version INTEGER NOT NULL CHECK (seal_version = 1),
                 seal_sha256 TEXT NOT NULL
                     CHECK (length(seal_sha256) = 64
                         AND seal_sha256 NOT GLOB '*[^0-9a-f]*')
             );
             PRAGMA user_version=17;",
        )?;
        backfill_completed_snapshot_seals_v1(&connection)?;
        Ok(snapshot_id)
    }

    fn build_attempt_audit(run_id: &str) -> Value {
        json!({
            "schema_version":"1.0",
            "run_id":run_id,
            "adapter":"build-observer",
            "adapter_version":"0.1.0",
            "profile_id":"web:build",
            "command_plan_digest":"a".repeat(64),
            "toolchain_executable_digest":"b".repeat(64),
            "environment_key_set_digest":"c".repeat(64),
            "validated_output_digest":"d".repeat(64),
            "outcome":"completed",
            "started_at":"2026-07-22T00:00:00.000Z",
            "finished_at":"2026-07-22T00:00:01.000Z",
            "environment_keys":["CI","PATH"]
        })
    }

    fn build_protocol(
        run_id: &str,
        conflicting_target: bool,
        mode: &str,
        effective_input_id: &str,
    ) -> String {
        let provenance = json!({
            "build_run_id":run_id,
            "profile_id":"web:build",
            "command_plan_digest":"a".repeat(64),
            "toolchain_executable_digest":"b".repeat(64),
            "environment_key_set_digest":"c".repeat(64),
            "validated_output_digest":"d".repeat(64),
            "logical_artifact_path":"dist/manifest.json",
            "artifact_digest":"e".repeat(64)
        });
        let common = |event: &str, seq: u64| {
            json!({
                "event":event,"protocol_version":"1.0","scan_id":run_id,
                "adapter":"build-observer","adapter_version":"0.1.0","seq":seq
            })
        };
        let target = if conflicting_target {
            "file:sha256:source"
        } else {
            "file:sha256:target"
        };
        let mut events = Vec::new();
        let mut started = common("scan_started", 1);
        started["root"] = json!("/fixture");
        started["safe_mode"] = json!(false);
        started["project_code_executed"] = json!(true);
        events.push(started);
        let mut profile = common("profile_declared", 2);
        profile["profile"] = json!({
            "id":"web:build","language":"typescript",
            "toolchain":"typescript 7.0.2","command":"scan","target":"server",
            "features":[],"environment":{"mode":"production"},
            "source_revision":"fixture","properties":{
                "profile_contract":"phase-parent-effective-v1",
                "profile_phase":"build",
                "parent_profile_id":"web:production:server",
                "effective_input_id":effective_input_id
            }
        });
        events.push(profile);
        for (seq, id, locator) in [
            (3, "file:sha256:source", "src/index.ts"),
            (4, "file:sha256:target", "src/lib.ts"),
        ] {
            let mut node = common("node_upsert", seq);
            node["node"] = json!({
                "id":id,"kind":"file","locator":locator,"display_name":locator,
                "properties":{"language":"typescript"}
            });
            events.push(node);
        }
        let mut edge = common("edge_upsert", 5);
        edge["edge"] = json!({
            "id":format!("edge:build:{run_id}"),"source":"file:sha256:source",
            "target":target,"kind":"imports","site_id":format!("site:build:{run_id}"),
            "phase":"build","environment":"server","profile_id":"web:build",
            "condition":{"op":"all","conditions":[
                {"op":"eq","key":"runtime","value":"server"},
                {"op":"eq","key":"mode","value":mode}
            ]},"resolution_status":"resolved","precision":"observed","generated":true,
            "evidence":[{"kind":"build","extractor":"build-observer",
                "extractor_version":"0.1.0","properties":provenance.clone()}]
        });
        events.push(edge);
        let mut site = common("dependency_site", 6);
        site["site"] = json!({
            "id":format!("site:build:{run_id}"),"source":"file:sha256:source",
            "kind":"import","specifier":"./lib","resolution_status":"resolved",
            "target_ids":[target],"profile_id":"web:build",
            "condition":{"op":"all","conditions":[
                {"op":"eq","key":"mode","value":mode},
                {"op":"eq","key":"runtime","value":"server"}
            ]},"precision":"observed","evidence":[{"kind":"build",
                "extractor":"build-observer","extractor_version":"0.1.0",
                "properties":provenance}]
        });
        events.push(site);
        let typed_site: DependencySite = serde_json::from_value(events[5]["site"].clone()).unwrap();
        let site_id = build_site_stable_id(&typed_site).unwrap();
        events[5]["site"]["id"] = json!(site_id);
        events[4]["edge"]["site_id"] = events[5]["site"]["id"].clone();
        let typed_edge: GraphEdge = serde_json::from_value(events[4]["edge"].clone()).unwrap();
        events[4]["edge"]["id"] = json!(build_edge_stable_id(&typed_edge).unwrap());
        let mut diagnostic = common("diagnostic", 7);
        diagnostic["diagnostic"] = json!({
            "id":format!("diagnostic:build:{run_id}"),
            "severity":"warning",
            "code":"build-observed",
            "message":"build observation retained",
            "properties":{"private_payload":"must-not-appear-in-doctor-summary"}
        });
        events.push(diagnostic);
        let coverage = json!({
            "profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":1,"resolved":1,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":true,
            "completeness":["build-observed"],"reasons":[]
        });
        let mut profile_completed = common("profile_completed", 8);
        profile_completed["profile_id"] = json!("web:build");
        profile_completed["coverage"] = coverage.clone();
        events.push(profile_completed);
        let mut completed = common("scan_completed", 9);
        completed["coverage"] = coverage;
        events.push(completed);
        events
            .into_iter()
            .map(|event| serde_json::to_string(&event).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn analysis_unit_ledger_tracks_partial_then_complete_stage_join() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("analysis-scan", Path::new("."), false)?;
        let row = |stage: &str| AnalysisUnitLedgerRecord {
            scan_id: "analysis-scan".into(),
            contract_version: "depgraph-analysis-unit-v1".into(),
            unit_id: "unit".into(),
            adapter: "go".into(),
            unit_root: "app".into(),
            stage: stage.into(),
            chunk_id: String::new(),
            chunk_index: None,
            chunk_count: None,
            status: "queued".into(),
            reused: false,
            source_paths: vec!["app/main.go".into()],
            context_paths: vec!["app/main.go".into()],
            auxiliary_paths: Vec::new(),
            context_fingerprint: Some("context".into()),
            input_fingerprint: Some("input".into()),
            dependency_ids: Vec::new(),
            unknown_dependencies: false,
            error: None,
        };
        let rows = vec![row("syntax"), row("semantic")];
        store.initialize_analysis_unit_ledger(
            "analysis-scan",
            "depgraph-analysis-unit-v1",
            Some("plan"),
            Some("input"),
            &rows,
        )?;
        let queued = store.analysis_coverage("analysis-scan")?.unwrap();
        assert!(!queued.complete);
        assert_eq!(queued.unanalysed_units, 1);

        let mut completed = rows;
        for row in &mut completed {
            row.status = "completed".into();
            row.reused = true;
        }
        let summary = store.finalize_analysis_unit_ledger("analysis-scan", &completed)?;
        assert!(summary.complete);
        assert_eq!(summary.completed_units, 1);
        assert_eq!(store.analysis_units("analysis-scan")?.len(), 2);
        Ok(())
    }

    /// A re-split swaps the rows of a failed, un-ingested execution unit for
    /// its replacements inside the attempt; it never removes a completed row,
    /// never addresses an unknown row, and never duplicates a chunk.
    #[test]
    fn analysis_unit_ledger_resplit_replaces_only_unfinished_rows() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("resplit-scan", Path::new("."), false)?;
        let row = |stage: &str, chunk_id: &str, index: u64, count: u64, paths: &[&str]| {
            AnalysisUnitLedgerRecord {
                scan_id: "resplit-scan".into(),
                contract_version: "depgraph-analysis-unit-v2".into(),
                unit_id: "unit".into(),
                adapter: "go".into(),
                unit_root: "app".into(),
                stage: stage.into(),
                chunk_id: chunk_id.into(),
                chunk_index: Some(index),
                chunk_count: Some(count),
                status: "queued".into(),
                reused: false,
                source_paths: paths.iter().map(|path| (*path).to_owned()).collect(),
                context_paths: vec!["app/a.go".into(), "app/b.go".into()],
                auxiliary_paths: Vec::new(),
                context_fingerprint: Some("context".into()),
                input_fingerprint: Some("input".into()),
                dependency_ids: Vec::new(),
                unknown_dependencies: false,
                error: None,
            }
        };
        let syntax = row("syntax", "syntax", 0, 1, &["app/a.go", "app/b.go"]);
        let whole = row("typed", "typed-whole", 0, 1, &["app/a.go", "app/b.go"]);
        let semantic = row("semantic", "semantic", 0, 1, &["app/a.go", "app/b.go"]);
        store.initialize_analysis_unit_ledger(
            "resplit-scan",
            "depgraph-analysis-unit-v2",
            Some("plan"),
            Some("input"),
            &[syntax.clone(), whole.clone(), semantic.clone()],
        )?;
        let typed_a = row("typed", "typed-a", 0, 2, &["app/a.go"]);
        let typed_b = row("typed", "typed-b", 1, 2, &["app/b.go"]);

        let mut unknown = whole.clone();
        unknown.chunk_id = "typed-missing".into();
        assert!(
            store
                .resplit_analysis_unit_ledger(
                    "resplit-scan",
                    &[unknown],
                    std::slice::from_ref(&typed_a)
                )
                .is_err()
        );
        assert!(
            store
                .resplit_analysis_unit_ledger(
                    "resplit-scan",
                    std::slice::from_ref(&whole),
                    std::slice::from_ref(&syntax)
                )
                .is_err(),
            "a replacement must not duplicate an existing chunk"
        );
        assert_eq!(store.analysis_units("resplit-scan")?.len(), 3);

        store.resplit_analysis_unit_ledger(
            "resplit-scan",
            std::slice::from_ref(&whole),
            &[typed_a.clone(), typed_b.clone()],
        )?;
        let rows = store.analysis_units("resplit-scan")?;
        assert_eq!(
            rows.iter()
                .map(|row| row.chunk_id.as_str())
                .collect::<Vec<_>>(),
            ["semantic", "syntax", "typed-a", "typed-b"]
        );

        let mut terminal = vec![syntax, typed_a, typed_b, semantic];
        for row in &mut terminal {
            row.status = "completed".into();
        }
        let summary = store.finalize_analysis_unit_ledger("resplit-scan", &terminal)?;
        assert!(summary.complete, "{:?}", summary.reasons);
        assert!(
            store
                .resplit_analysis_unit_ledger(
                    "resplit-scan",
                    std::slice::from_ref(&terminal[1]),
                    &[whole],
                )
                .is_err(),
            "a completed row is never superseded"
        );
        Ok(())
    }

    #[test]
    fn resplit_of_one_pre_split_batch_keeps_retained_chunk_and_coverage_joins() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("resplit-scan", Path::new("."), false)?;
        let row = |stage: &str, chunk: &str, index: u64, count: u64, paths: &[&str]| {
            AnalysisUnitLedgerRecord {
                scan_id: "resplit-scan".into(),
                contract_version: "depgraph-analysis-unit-v2".into(),
                unit_id: "unit".into(),
                adapter: "go".into(),
                unit_root: "app".into(),
                stage: stage.into(),
                chunk_id: chunk.into(),
                chunk_index: Some(index),
                chunk_count: Some(count),
                status: "queued".into(),
                reused: false,
                source_paths: paths.iter().map(|path| (*path).into()).collect(),
                context_paths: vec!["app/a.go".into(), "app/b.go".into(), "app/c.go".into()],
                auxiliary_paths: Vec::new(),
                context_fingerprint: Some("context".into()),
                input_fingerprint: Some("input".into()),
                dependency_ids: Vec::new(),
                unknown_dependencies: false,
                error: None,
            }
        };
        let syntax = row(
            "syntax",
            "syntax",
            0,
            1,
            &["app/a.go", "app/b.go", "app/c.go"],
        );
        let typed_ab = row("typed", "typed-ab", 0, 2, &["app/a.go", "app/b.go"]);
        let typed_c = row("typed", "typed-c", 1, 2, &["app/c.go"]);
        let semantic = row(
            "semantic",
            "semantic",
            0,
            1,
            &["app/a.go", "app/b.go", "app/c.go"],
        );
        store.initialize_analysis_unit_ledger(
            "resplit-scan",
            "depgraph-analysis-unit-v2",
            Some("plan"),
            Some("input"),
            &[
                syntax.clone(),
                typed_ab.clone(),
                typed_c.clone(),
                semantic.clone(),
            ],
        )?;
        let typed_a = row("typed", "typed-a", 0, 3, &["app/a.go"]);
        let typed_b = row("typed", "typed-b", 2, 3, &["app/b.go"]);
        store.resplit_analysis_unit_ledger(
            "resplit-scan",
            std::slice::from_ref(&typed_ab),
            &[typed_a.clone(), typed_b.clone()],
        )?;
        let mut terminal = vec![syntax, typed_a, typed_c, typed_b, semantic];
        for row in &mut terminal {
            row.status = "completed".into();
        }
        let summary = store.finalize_analysis_unit_ledger("resplit-scan", &terminal)?;
        assert!(summary.complete, "{:?}", summary.reasons);
        let retained = store
            .analysis_units("resplit-scan")?
            .into_iter()
            .find(|row| row.chunk_id == "typed-c")
            .expect("retained sibling");
        assert_eq!(retained.chunk_index, Some(1));
        assert_eq!(retained.chunk_count, Some(2));
        Ok(())
    }

    #[test]
    fn analysis_coverage_separates_terminal_execution_from_semantic_precision() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("semantic-scan", Path::new("/tmp/project"), false)?;
        let row = |stage: &str, chunk_id: &str| AnalysisUnitLedgerRecord {
            scan_id: "semantic-scan".into(),
            contract_version: "depgraph-analysis-unit-v2".into(),
            unit_id: "unit".into(),
            adapter: "go".into(),
            unit_root: "app".into(),
            stage: stage.into(),
            chunk_id: chunk_id.into(),
            chunk_index: Some(0),
            chunk_count: Some(1),
            status: "queued".into(),
            reused: false,
            source_paths: vec!["app/main.go".into()],
            context_paths: vec!["app/main.go".into()],
            auxiliary_paths: Vec::new(),
            context_fingerprint: Some("context".into()),
            input_fingerprint: Some("input".into()),
            dependency_ids: Vec::new(),
            unknown_dependencies: false,
            error: None,
        };
        let rows = vec![row("syntax", "syntax"), row("semantic", "semantic")];
        store.initialize_analysis_unit_ledger(
            "semantic-scan",
            "depgraph-analysis-unit-v2",
            Some("plan"),
            Some("input"),
            &rows,
        )?;

        let profile = |id: &str, stage: &str, seq: u64| {
            let declared = json!({
                "event":"profile_declared", "protocol_version":"1.0",
                "scan_id":"semantic-scan", "adapter":"go", "adapter_version":"0.1.0",
                "seq":seq, "profile":{
                    "id":id, "language":"go", "features":[], "environment":{},
                    "properties":{
                        "analysis_unit_contract":"depgraph-analysis-unit-v2",
                        "analysis_base_profile_id":"go:base",
                        "analysis_unit_id":"unit", "analysis_unit_root":"app",
                        "analysis_stage":stage
                    }
                }
            });
            declared
        };
        for (id, stage, seq) in [
            ("logical-syntax", "syntax", 1),
            ("logical-semantic", "semantic", 2),
        ] {
            store.ingest_event(&profile(id, stage, seq))?;
        }
        let completion = |id: &str, completeness: &[&str], seq: u64| {
            json!({
                "event":"profile_completed", "protocol_version":"1.0",
                "scan_id":"semantic-scan", "adapter":"go", "adapter_version":"0.1.0",
                "seq":seq, "profile_id":id, "coverage":{
                    "profiles":1, "files_discovered":1, "files_analyzed":1, "files_skipped":0,
                    "dependency_sites":0, "resolved":0, "candidates":0, "external":0,
                    "unresolved":0, "unsupported_syntax":0, "project_code_executed":false,
                    "completeness":completeness, "reasons":[]
                }
            })
        };
        store.ingest_event(&completion("logical-syntax", &["syntax-complete"], 3))?;
        // The semantic worker completed its process but explicitly did not
        // establish semantic precision for this unit.
        store.ingest_event(&completion("logical-semantic", &["syntax-complete"], 4))?;

        let mut completed = rows;
        for row in &mut completed {
            row.status = "completed".into();
        }
        let summary = store.finalize_analysis_unit_ledger("semantic-scan", &completed)?;
        assert!(summary.complete);
        assert_eq!(summary.completed_units, 1);
        assert_eq!(summary.semantic_complete_units, 0);
        Ok(())
    }

    #[test]
    fn analysis_unit_ingest_and_terminal_status_commit_or_rollback_together() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("atomic-analysis", Path::new("."), false)?;
        let row = AnalysisUnitLedgerRecord {
            scan_id: "atomic-analysis".into(),
            contract_version: "depgraph-analysis-unit-v1".into(),
            unit_id: "unit".into(),
            adapter: "go".into(),
            unit_root: ".".into(),
            stage: "syntax".into(),
            chunk_id: String::new(),
            chunk_index: None,
            chunk_count: None,
            status: "queued".into(),
            reused: false,
            source_paths: Vec::new(),
            context_paths: Vec::new(),
            auxiliary_paths: Vec::new(),
            context_fingerprint: None,
            input_fingerprint: None,
            dependency_ids: Vec::new(),
            unknown_dependencies: false,
            error: None,
        };
        store.initialize_analysis_unit_ledger(
            "atomic-analysis",
            "depgraph-analysis-unit-v1",
            None,
            None,
            &[row],
        )?;
        let invalid = serde_json::json!({
            "event": "not-a-protocol-event",
            "scan_id": "atomic-analysis"
        });
        assert!(
            store
                .ingest_events_with_analysis_unit(
                    "atomic-analysis",
                    &[&invalid],
                    "unit",
                    ".",
                    "syntax",
                    "",
                    "completed",
                    false,
                    None,
                )
                .is_err()
        );
        assert_eq!(store.analysis_units("atomic-analysis")?[0].status, "queued");

        let started = serde_json::json!({
            "event": "scan_started",
            "scan_id": "atomic-analysis",
            "project_code_executed": false
        });
        store.ingest_events_with_analysis_unit(
            "atomic-analysis",
            &[&started],
            "unit",
            ".",
            "syntax",
            "",
            "completed",
            false,
            None,
        )?;
        assert_eq!(
            store.analysis_units("atomic-analysis")?[0].status,
            "completed"
        );
        Ok(())
    }

    #[test]
    fn plain_scan_node_lookups_use_pk_plan_and_match_build_coverage_parity() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        ingest_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
        )?;
        let base_snapshot_id = store.current_snapshot_id()?.context("base snapshot")?;
        let base = store.load_completed_snapshot(&base_snapshot_id)?;

        // Verify plain single-node lookup uses the PK index directly.
        let single_plan = store
            .connection
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id, kind, locator, display_name, properties_json
                   FROM nodes
                  WHERE scan_id=?1 AND id=?2",
            )?
            .query_map(params!["scan-golden", base.nodes[0].id.as_str()], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(
            single_plan
                .iter()
                .any(|step| { step.contains("SEARCH nodes USING INDEX sqlite_autoindex_nodes_1") }),
            "plain single-node query must seek PK: {single_plan:?}"
        );

        // Verify plain paged lookup streams PK order without TEMP B-TREE or WINDOW.
        let page_plan = store
            .connection
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id, kind, locator, display_name
                   FROM nodes
                  WHERE scan_id=?1
                  ORDER BY id COLLATE BINARY
                  LIMIT ?2 OFFSET ?3",
            )?
            .query_map(params!["scan-golden", 10_i64, 0_i64], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(
            page_plan
                .iter()
                .any(|step| { step.contains("SEARCH nodes USING INDEX sqlite_autoindex_nodes_1") }),
            "plain paged query must seek scan_id PK prefix: {page_plan:?}"
        );
        assert!(
            !page_plan
                .iter()
                .any(|step| step.contains("TEMP B-TREE") || step.contains("WINDOW")),
            "plain paged query must not materialize TEMP B-TREE or WINDOW: {page_plan:?}"
        );

        // Verify plain scan coverage, single-node lookup, and pagination match full snapshot.
        assert_eq!(
            snapshot::load_completed_snapshot_coverage(&store.connection, &base_snapshot_id)?,
            base.coverage
        );
        assert_eq!(
            store
                .completed_snapshot_details(&base_snapshot_id)?
                .coverage,
            base.coverage
        );
        assert_node_page_matches_snapshot(&mut store, &base_snapshot_id, &base)?;
        for expected in &base.nodes {
            let found = store
                .find_completed_snapshot_node(&base_snapshot_id, &expected.id, || false)?
                .unwrap_or_else(|| panic!("missing plain node {}", expected.id));
            assert_eq!(found, *expected);
        }
        assert_eq!(
            store.find_completed_snapshot_node(&base_snapshot_id, "missing:node", || false)?,
            None
        );
        let one_page = store.find_completed_snapshot_nodes_page(
            &base_snapshot_id,
            "",
            NodeTextMatch::Contains,
            &[],
            0,
            1,
            || false,
        )?;
        assert_eq!(one_page.items.len(), 1);
        assert_eq!(one_page.total_items, base.nodes.len() as u64);
        let past_end = store.find_completed_snapshot_nodes_page(
            &base_snapshot_id,
            "",
            NodeTextMatch::Contains,
            &[],
            base.nodes.len() + 10,
            10,
            || false,
        )?;
        assert!(past_end.items.is_empty());
        assert_eq!(past_end.total_items, base.nodes.len() as u64);

        // Layer a build overlay and verify SQL-only coverage & node lookup parity.
        let audit = build_attempt_audit("build-coverage-parity");
        store.save_build_audit(&audit)?;
        store.start_build_attempt("scan-golden", &audit)?;
        let effective_input_id = canonical_effective_input_id(&base.profiles[0]);
        let protocol = validate_build_ndjson(Cursor::new(build_protocol(
            "build-coverage-parity",
            false,
            "production",
            &effective_input_id,
        )))?;
        store.save_build_delta("build-coverage-parity", &protocol)?;
        store.finish_build_attempt("build-coverage-parity", "completed", None, true)?;
        let build_snapshot_id = store.current_snapshot_id()?.context("build snapshot")?;
        let build_full = store.load_completed_snapshot(&build_snapshot_id)?;
        assert_eq!(
            snapshot::load_completed_snapshot_coverage(&store.connection, &build_snapshot_id)?,
            build_full.coverage
        );
        assert_eq!(
            store
                .completed_snapshot_details(&build_snapshot_id)?
                .coverage,
            build_full.coverage
        );
        for expected in &build_full.nodes {
            let found = store
                .find_completed_snapshot_node(&build_snapshot_id, &expected.id, || false)?
                .unwrap_or_else(|| panic!("missing build node {}", expected.id));
            assert_eq!(found, *expected);
        }
        Ok(())
    }

    #[test]
    fn prospective_scan_identity_cache_reuses_hash_and_rejects_tampering() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let scan_id = stage_protocol_fixture(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            Some("fixture-revision"),
        )?;
        let validation = store.validate_scan_for_completion(&scan_id)?;
        let prospective = store.prospective_scan_snapshot_id(&scan_id)?;
        let completed = store.finish_validated_scan(validation, true)?;
        assert_eq!(completed.snapshot_id, prospective);
        assert!(store.verify_snapshot_integrity(&prospective)?.valid);

        // Direct SQL mutation on the same connection after prospective hashing
        // must invalidate the cached identity and fail closed on completion.
        let tampered_scan_id = "scan-tampered-prospective";
        stage_protocol_fixture_with_scan_id(
            &mut store,
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson"),
            tampered_scan_id,
            Some("tampered-revision"),
        )?;
        let validation = store.validate_scan_for_completion(tampered_scan_id)?;
        let prospective_tampered = store.prospective_scan_snapshot_id(tampered_scan_id)?;
        store.connection.execute(
            "UPDATE nodes SET display_name='tampered' WHERE scan_id=?1",
            [tampered_scan_id],
        )?;
        let completed_tampered = store.finish_validated_scan(validation, false)?;
        assert_ne!(
            completed_tampered.snapshot_id, prospective_tampered,
            "tampered scan must recompute identity instead of reusing stale prospective hash"
        );
        assert!(
            store
                .verify_snapshot_integrity(&completed_tampered.snapshot_id)?
                .valid
        );
        Ok(())
    }
}
