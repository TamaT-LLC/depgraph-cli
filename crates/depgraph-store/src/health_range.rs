//! Bounded, range-oriented read access for snapshot-scoped health analysis.
//!
//! The whole-snapshot health path materializes every node, edge, site, and
//! evidence record before a single subject is analyzed. This module lets the
//! core health analyzer plan a partition of the subject id space from SQL
//! aggregates only, then load each range with everything that targets its
//! subjects. Range boundaries are an execution partition, not a semantic one:
//! every subject still sees all of its inbound edges and sites regardless of
//! which range the sources belong to, so a target used only from a later range
//! is never mistaken for an unused subject.
//!
//! All loaders charge one budget step per materialized row through
//! [`HealthWorkBudget`], so a caller can bound each phase independently and
//! stops before the records of a range are complete. The stored rows of the
//! next ranges may wait in memory uncharged; [`HealthRangeReader`] bounds them
//! by their size.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, Params, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    CoverageRecord, EdgeRecord, NodeRecord, ProfileMatrixRecord, ProfileRecord, ScanRecord,
    SiteRecord, Store,
    health_dependency::load_graph_without_records,
    health_rows::HealthRangeReader,
    incremental,
    profile_matrix::refresh_profile_matrix,
    query_graph::IdTable,
    read::{EDGES, NODES, SITES, edge_record, node_record, site_record},
    row_scan::{RecordTable, RowCells, select_records, visit_rows},
    snapshot::{load_completed_snapshot_record, load_scan_record},
};

/// Contract version of [`HealthRangePlan`] and of the digests derived from it.
pub const HEALTH_RANGE_PLAN_CONTRACT_VERSION: &str = "depgraph-health-range-plan-v1";

/// Node kinds that become health subjects.
pub(crate) const SUBJECT_KINDS: [&str; 3] = ["file", "symbol", "type"];
pub(crate) const SUBJECT_KINDS_SQL: &str = "('file', 'symbol', 'type')";

/// Estimated work per subject, inbound edge, inbound site, and Go profile.
///
/// The constants deliberately over-approximate the analyzer's per-row steps
/// so a planned range normally finishes inside its budget; an overrun is
/// recovered by re-splitting the range, never by raising a limit.
pub const HEALTH_RANGE_ESTIMATE_PER_SUBJECT: u64 = 6;
pub const HEALTH_RANGE_ESTIMATE_PER_EDGE: u64 = 6;
pub const HEALTH_RANGE_ESTIMATE_PER_SITE: u64 = 3;
pub const HEALTH_RANGE_ESTIMATE_PER_GO_PROFILE: u64 = 3;

/// A range is closed once its estimate reaches `per_range_work / SAFETY`.
const HEALTH_RANGE_ESTIMATE_SAFETY_DIVISOR: u64 = 2;

const SQL_BATCH_SIZE: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HealthWorkError {
    #[error("health range work was cancelled")]
    Cancelled,
    #[error("health range work exhausted its bounded budget")]
    ResourceExhausted,
}

/// Per-phase work accounting supplied by the caller.
///
/// Every materialized row costs one step. Implementations decide the budget
/// and the cancellation source; the store only reports the outcome.
pub trait HealthWorkBudget {
    fn step(&mut self) -> std::result::Result<(), HealthWorkError>;
}

/// Simple counting budget without an external cancellation source.
#[derive(Clone, Debug)]
pub struct CountingHealthWorkBudget {
    used: u64,
    maximum: u64,
}

impl CountingHealthWorkBudget {
    #[must_use]
    pub const fn new(maximum: u64) -> Self {
        Self { used: 0, maximum }
    }

    #[must_use]
    pub const fn used(&self) -> u64 {
        self.used
    }
}

impl HealthWorkBudget for CountingHealthWorkBudget {
    fn step(&mut self) -> std::result::Result<(), HealthWorkError> {
        if self.used >= self.maximum {
            return Err(HealthWorkError::ResourceExhausted);
        }
        self.used += 1;
        Ok(())
    }
}

/// Find the typed budget outcome inside an `anyhow` error chain.
#[must_use]
pub fn health_work_error(error: &anyhow::Error) -> Option<HealthWorkError> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<HealthWorkError>().copied())
}

fn charge(budget: &mut dyn HealthWorkBudget) -> Result<()> {
    budget.step().map_err(anyhow::Error::from)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthRangeLimits {
    /// Work budget of each phase and each range (unchanged production constant).
    pub per_range_work: u64,
    /// Maximum number of planned ranges, including re-splits.
    pub max_ranges: u32,
    /// Maximum rows the planner may read before failing closed.
    pub planner_rows: u64,
    /// Maximum times a range that overran its budget may be split in half.
    pub max_resplit_depth: u8,
}

/// Which snapshot input a health request addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthInputSelector<'a> {
    CompletedSnapshot(&'a str),
    Attempt(&'a str),
}

/// One layer of a completed snapshot's reconstruction chain, top-down.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HealthLayer {
    Scan {
        scan_id: String,
    },
    SemanticNoop {
        scan_id: String,
        parent_snapshot_id: String,
    },
    BuildDelta {
        attempt_id: String,
        base_scan_id: String,
    },
    RuntimeSessions {
        session_ids: Vec<String>,
    },
}

/// Resolved identity of one health input, fixed before any heavy read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthInputIdentity {
    pub snapshot_id: Option<String>,
    pub attempt_id: Option<String>,
    /// Scan whose normalized tables hold the base graph.
    pub base_scan_id: String,
    /// Reconstruction layers, top-down. A plain snapshot has exactly one
    /// `Scan` layer.
    pub layers: Vec<HealthLayer>,
    pub layer_digest: String,
    /// Bound for `attempt:` inputs so a staging scan that progressed never
    /// reuses stale range results.
    pub staging_fingerprint: Option<String>,
    pub analysis_plan_id: Option<String>,
    pub analysis_input_digest: Option<String>,
}

impl HealthInputIdentity {
    /// A plain input reads one scan's normalized tables without overlays and
    /// can therefore be planned and loaded by target-keyed ranges.
    #[must_use]
    pub fn is_plain(&self) -> bool {
        matches!(self.layers.as_slice(), [HealthLayer::Scan { .. }])
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthTargetStats {
    pub nodes_by_kind: BTreeMap<String, u64>,
    pub subjects: u64,
    pub edges: u64,
    pub sites: u64,
    pub site_targets: u64,
    pub targetless_sites: u64,
    pub evidence: u64,
    pub profiles: u64,
    pub go_profiles: u64,
    pub go_module_nodes: u64,
    pub manifest_sites: u64,
    pub ledger_incomplete_units: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RangeSplitReason {
    BudgetReached,
    Tail,
    ResplitAfterOverrun { parent: u32, depth: u8 },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthRange {
    pub index: u32,
    /// Inclusive lower bound of the sorted subject id interval.
    pub first_subject_id: String,
    /// Inclusive upper bound of the sorted subject id interval.
    pub last_subject_id: String,
    pub subject_count: u64,
    pub inbound_edge_count: u64,
    pub inbound_site_count: u64,
    pub estimated_work: u64,
    pub split_reason: RangeSplitReason,
}

impl HealthRange {
    /// About how many edges and sites reach the range.
    pub(crate) fn expected_inbound_rows(&self) -> u64 {
        self.inbound_edge_count + self.inbound_site_count
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthRangePlan {
    pub contract_version: String,
    pub identity: HealthInputIdentity,
    pub limits: HealthRangeLimits,
    pub stats: HealthTargetStats,
    pub ranges: Vec<HealthRange>,
    pub plan_digest: String,
    pub planner_work_used: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthTargetlessSiteFlags {
    pub candidate: bool,
    pub unresolved: bool,
    pub dynamic: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthLedgerUnit {
    pub unit_id: String,
    pub stage: String,
    pub chunk_id: String,
    pub status: String,
}

/// Snapshot-wide health inputs that every range shares.
///
/// Everything here is O(profiles + Go packages + skipped files); the graph
/// itself is never loaded through this projection.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct HealthGlobalInput {
    pub scan: ScanRecord,
    pub profiles: Vec<ProfileRecord>,
    pub profile_matrix: ProfileMatrixRecord,
    pub coverage: CoverageRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_dependency_coverage: Option<crate::AnalysisDependencyCoverage>,
    /// `file_coverage` paths that were skipped or unsupported.
    pub coverage_omitted_paths: Vec<String>,
    /// Distinct `language` values of subject nodes; `None` marks subjects
    /// without a string language.
    pub subject_languages: Vec<Option<String>>,
    /// Go module/package nodes (identity source for package scopes).
    pub go_module_nodes: Vec<NodeRecord>,
    /// Every edge whose target is a Go module node (package projection input).
    pub go_package_edges: Vec<EdgeRecord>,
    /// `candidates` sites with at least one Go module node target.
    pub go_candidate_sites: Vec<SiteRecord>,
    pub targetless_sites: HealthTargetlessSiteFlags,
    pub ledger_incomplete_units: Vec<HealthLedgerUnit>,
    pub ledger_incomplete_unit_count: u64,
    pub work_used: u64,
}

impl HealthGlobalInput {
    /// Stable digest of the shared context; range checkpoints are bound to it.
    #[must_use]
    pub fn digest(&self) -> String {
        let payload = json!({
            "analysis_dependency_coverage": self.analysis_dependency_coverage,
            "coverage": self.coverage,
            "coverage_omitted_paths": self.coverage_omitted_paths,
            "go_candidate_sites": self.go_candidate_sites,
            "go_module_nodes": self.go_module_nodes,
            "go_package_edges": self.go_package_edges,
            "ledger_incomplete_unit_count": self.ledger_incomplete_unit_count,
            "ledger_incomplete_units": self.ledger_incomplete_units,
            "profile_matrix_entries": self
                .profile_matrix
                .entries
                .iter()
                .map(|entry| json!({
                    "id": entry.id,
                    "language": entry.language,
                    "profile_ids": entry.profile_ids,
                }))
                .collect::<Vec<_>>(),
            "profiles": self.profiles,
            "scan_status": self.scan.status,
            "subject_languages": self.subject_languages,
            "targetless_sites": self.targetless_sites,
        });
        sha256_hex(depgraph_protocol::canonical_json(&payload).as_bytes())
    }
}

/// The subjects of one range and their complete inbound side.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct HealthRangeInput {
    pub range: HealthRange,
    pub subjects: Vec<NodeRecord>,
    /// Edges whose target is in the range, ordered by edge id.
    pub inbound_edges: Vec<EdgeRecord>,
    /// Sites with at least one target in the range, ordered by site id.
    pub inbound_sites: Vec<SiteRecord>,
    /// Sites in `inbound_sites` that carry dynamic-import evidence.
    pub dynamic_site_ids: BTreeSet<String>,
    pub work_used: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(&Sha256::digest(bytes)))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn analysis_plan_identity(
    connection: &Connection,
    scan_id: &str,
) -> Result<(Option<String>, Option<String>)> {
    Ok(connection
        .query_row(
            "SELECT plan_id, input_digest FROM analysis_scan_metadata WHERE scan_id=?1",
            [scan_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                ))
            },
        )
        .optional()?
        .unwrap_or((None, None)))
}

fn staging_fingerprint(connection: &Connection, scan: &ScanRecord) -> Result<String> {
    let (nodes, edges, sites, evidence): (u64, u64, u64, u64) = connection.query_row(
        "SELECT (SELECT COUNT(*) FROM nodes WHERE scan_id=?1),
                (SELECT COUNT(*) FROM edges WHERE scan_id=?1),
                (SELECT COUNT(*) FROM sites WHERE scan_id=?1),
                (SELECT COUNT(*) FROM evidence WHERE scan_id=?1)",
        [&scan.id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let mut ledger = connection.prepare(
        "SELECT unit_id, unit_root, stage, chunk_id, status, reused
           FROM analysis_unit_ledger WHERE scan_id=?1
          ORDER BY unit_id COLLATE BINARY, unit_root COLLATE BINARY,
                   stage COLLATE BINARY, chunk_id COLLATE BINARY",
    )?;
    let ledger_rows = ledger
        .query_map([&scan.id], |row| {
            Ok(json!([
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, bool>(5)?,
            ]))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let payload = json!({
        "completed_at": scan.completed_at,
        "counts": [nodes, edges, sites, evidence],
        "error": scan.error,
        "ledger": ledger_rows,
        "status": scan.status,
    });
    Ok(sha256_hex(
        depgraph_protocol::canonical_json(&payload).as_bytes(),
    ))
}

fn resolve_completed_layers(
    connection: &Connection,
    snapshot_id: &str,
    layers: &mut Vec<HealthLayer>,
    visited: &mut BTreeSet<String>,
) -> Result<String> {
    if !visited.insert(snapshot_id.to_owned()) {
        bail!("completed snapshot parent cycle detected while resolving health input");
    }
    let record = load_completed_snapshot_record(connection, snapshot_id)?
        .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
    let semantic_noop = record.build_attempt_id.is_none()
        && record.runtime_session_ids.is_empty()
        && incremental::scan_is_semantic_noop_overlay(connection, &record.scan_id)?;
    if semantic_noop {
        let parent_id = record
            .parent_snapshot_id
            .clone()
            .context("semantic no-op overlay has no parent completed snapshot")?;
        layers.push(HealthLayer::SemanticNoop {
            scan_id: record.scan_id.clone(),
            parent_snapshot_id: parent_id.clone(),
        });
        return resolve_completed_layers(connection, &parent_id, layers, visited);
    }
    let parent_record = record
        .parent_snapshot_id
        .as_deref()
        .map(|parent_id| {
            load_completed_snapshot_record(connection, parent_id)?
                .with_context(|| format!("parent completed snapshot {parent_id} was not found"))
        })
        .transpose()?;
    let layered = matches!(record.source_kind.as_str(), "build" | "runtime");
    let parent_runtime_ids = parent_record
        .as_ref()
        .map(|parent| parent.runtime_session_ids.as_slice())
        .unwrap_or(&[]);
    let new_runtime_ids = record
        .runtime_session_ids
        .iter()
        .filter(|id| !parent_runtime_ids.contains(id))
        .cloned()
        .collect::<Vec<_>>();
    if !new_runtime_ids.is_empty() {
        layers.push(HealthLayer::RuntimeSessions {
            session_ids: new_runtime_ids,
        });
    }
    if let Some(attempt_id) = &record.build_attempt_id
        && parent_record
            .as_ref()
            .and_then(|parent| parent.build_attempt_id.as_deref())
            != Some(attempt_id.as_str())
    {
        layers.push(HealthLayer::BuildDelta {
            attempt_id: attempt_id.clone(),
            base_scan_id: record.scan_id.clone(),
        });
    }
    if layered && let Some(parent_id) = record.parent_snapshot_id.as_deref() {
        return resolve_completed_layers(connection, parent_id, layers, visited);
    }
    if incremental::scan_is_semantic_noop_overlay(connection, &record.scan_id)? {
        let parent_id = connection
            .query_row(
                "SELECT parent_snapshot_id FROM scans WHERE id=?1",
                [&record.scan_id],
                |row| row.get::<_, Option<String>>(0),
            )?
            .context("semantic no-op overlay has no parent completed snapshot")?;
        layers.push(HealthLayer::SemanticNoop {
            scan_id: record.scan_id.clone(),
            parent_snapshot_id: parent_id.clone(),
        });
        return resolve_completed_layers(connection, &parent_id, layers, visited);
    }
    layers.push(HealthLayer::Scan {
        scan_id: record.scan_id.clone(),
    });
    Ok(record.scan_id)
}

fn layer_digest(layers: &[HealthLayer]) -> String {
    sha256_hex(depgraph_protocol::canonical_json(&json!(layers)).as_bytes())
}

/// Sorted cursor over `(key, count)` rows.
struct CountCursor<'conn> {
    rows: rusqlite::Rows<'conn>,
    current: Option<(String, u64)>,
}

impl CountCursor<'_> {
    fn advance(&mut self) -> Result<()> {
        self.current = match self.rows.next()? {
            Some(row) => Some((row.get::<_, String>(0)?, row.get::<_, u64>(1)?)),
            None => None,
        };
        Ok(())
    }

    /// Return the count for `key`, consuming every row with a smaller key.
    fn count_for(&mut self, key: &str, rows_read: &mut u64) -> Result<u64> {
        loop {
            match &self.current {
                Some((current, count)) if current.as_str() == key => {
                    let count = *count;
                    *rows_read += 1;
                    self.advance()?;
                    return Ok(count);
                }
                Some((current, _)) if current.as_str() < key => {
                    *rows_read += 1;
                    self.advance()?;
                }
                _ => return Ok(0),
            }
        }
    }
}

/// What one pass over the sites of a scan finds.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub(crate) struct SiteFacts {
    sites: u64,
    targets: u64,
    manifest_sites: u64,
    targetless_sites: u64,
    /// Whether some site without targets is a candidate, unresolved, or of a
    /// kind that loads dynamically.
    targetless: HealthTargetlessSiteFlags,
}

/// The facts that this connection has recorded for the scan, if any.
fn recorded_site_facts(connection: &Connection, scan_id: &str) -> Result<Option<SiteFacts>> {
    let is_recorded = connection
        .prepare_cached(
            "SELECT 1 FROM sqlite_temp_master WHERE type='table' AND name='health_site_facts'",
        )?
        .exists([])?;
    if !is_recorded {
        return Ok(None);
    }
    connection
        .query_row(
            "SELECT facts_json FROM temp.health_site_facts WHERE scan_id=?1",
            [scan_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|facts| Ok(serde_json::from_str(&facts)?))
        .transpose()
}

/// The number of site targets, if the site facts are recorded.
#[cfg(test)]
fn has_site_target_projection(connection: &Connection, scan_id: &str) -> Result<Option<u64>> {
    Ok(recorded_site_facts(connection, scan_id)?.map(|facts| facts.targets))
}

/// Reads the site facts, hands every target to `on_target`, and records the
/// facts for later requests on this connection.
///
/// Every target is one step of `budget`, taken before it is handed over. When
/// the budget fails, nothing is recorded.
fn read_site_facts(
    connection: &Connection,
    scan_id: &str,
    budget: &mut dyn HealthWorkBudget,
    on_target: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<SiteFacts> {
    let facts = visit_site_facts(connection, scan_id, &mut |target_id, _| {
        charge(budget)?;
        on_target(target_id)
    })?;
    release_site_facts(connection)?;
    connection.execute_batch(
        "CREATE TEMP TABLE health_site_facts (scan_id TEXT NOT NULL, facts_json TEXT NOT NULL);",
    )?;
    connection.execute(
        "INSERT INTO temp.health_site_facts(scan_id, facts_json) VALUES (?1, ?2)",
        params![scan_id, serde_json::to_string(&facts)?],
    )?;
    Ok(facts)
}

/// Passes over the sites of a scan and hands each of their targets to
/// `on_target`, with the rowid of the site.
pub(crate) fn visit_site_facts(
    connection: &Connection,
    scan_id: &str,
    on_target: &mut dyn FnMut(&str, i64) -> Result<()>,
) -> Result<SiteFacts> {
    let mut facts = SiteFacts::default();
    visit_rows(
        connection,
        "sites",
        "rowid, kind, resolution_status, target_ids_json",
        scan_id,
        &mut |row| {
            let rowid = row.get(0)?;
            let kind = row.get_ref(1)?.as_str()?;
            let targets_before = facts.targets;
            visit_site_targets(connection, row.get_ref(3)?.as_str()?, &mut |target_id| {
                facts.targets += 1;
                on_target(target_id, rowid)
            })?;
            facts.sites += 1;
            facts.manifest_sites += u64::from(MANIFEST_SITE_KINDS.contains(&kind));
            if facts.targets == targets_before {
                let resolution_status = row.get_ref(2)?.as_str()?;
                facts.targetless_sites += 1;
                facts.targetless.candidate |= resolution_status == "candidates";
                facts.targetless.unresolved |= resolution_status == "unresolved";
                facts.targetless.dynamic |= matches!(kind, "dynamic_import" | "dynamic-load");
            }
            Ok(())
        },
    )?;
    Ok(facts)
}

/// Hands every element of a site's `target_ids_json` to `visit`.
pub(crate) fn visit_site_targets(
    connection: &Connection,
    target_ids_json: &str,
    visit: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    #[derive(Deserialize)]
    struct TargetId<'a>(#[serde(borrow)] Cow<'a, str>);

    if target_ids_json == "[]" {
        return Ok(());
    }
    if let Ok(target_ids) = serde_json::from_str::<Vec<TargetId<'_>>>(target_ids_json) {
        return target_ids.iter().try_for_each(|id| visit(&id.0));
    }
    let mut statement =
        connection.prepare_cached("SELECT CAST(value AS TEXT) FROM json_each(?1)")?;
    let mut rows = statement.query([target_ids_json])?;
    while let Some(row) = rows.next()? {
        visit(row.get_ref(0)?.as_str()?)?;
    }
    Ok(())
}

/// Planner-side budget: counts site targets toward `planner_rows` and polls
/// cancellation at the same 4,096-row cadence as the rest of the planner.
struct PlannerRowBudget<'a> {
    rows_read: &'a mut u64,
    limit: u64,
    cancelled: &'a mut dyn FnMut() -> bool,
}

impl HealthWorkBudget for PlannerRowBudget<'_> {
    fn step(&mut self) -> std::result::Result<(), HealthWorkError> {
        *self.rows_read += 1;
        if *self.rows_read > self.limit {
            return Err(HealthWorkError::ResourceExhausted);
        }
        if self.rows_read.is_multiple_of(4096) && (self.cancelled)() {
            return Err(HealthWorkError::Cancelled);
        }
        Ok(())
    }
}

fn release_site_facts(connection: &Connection) -> Result<()> {
    connection.execute_batch("DROP TABLE IF EXISTS temp.health_site_facts;")?;
    Ok(())
}

/// The kinds of the sites that declare a dependency in a manifest and can have findings.
pub const MANIFEST_SITE_KINDS: [&str; 5] = [
    "cargo_dependency",
    "module_requirement",
    "package_dependency",
    "package_peer_dependency",
    "package_optional_dependency",
];

/// Whether the sites of this kind declare a dependency, which includes the extras and
/// dependency groups of a Python package. Those two have no findings, but tell where the
/// imports of a dependency lead.
#[must_use]
pub fn is_declaration_site_kind(kind: &str) -> bool {
    MANIFEST_SITE_KINDS.contains(&kind)
        || matches!(
            kind,
            "package_extra_dependency" | "package_group_dependency"
        )
}

/// The subjects of a scan, found through the indexes alone.
fn all_subjects_condition() -> String {
    format!(
        "scan_id=?1 AND +rowid IN (
             SELECT rowid FROM nodes WHERE scan_id=?1 AND kind IN {SUBJECT_KINDS_SQL})"
    )
}

/// Hands the subject ids from `first` to `last` to `visit`, in order. It passes
/// over all subjects of the scan, so it is for ranges that hold most of them.
pub(crate) fn visit_subject_ids(
    connection: &Connection,
    scan_id: &str,
    first: &str,
    last: &str,
    visit: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT id FROM nodes WHERE {} AND id BETWEEN ?2 AND ?3 ORDER BY id",
        all_subjects_condition()
    ))?;
    let mut rows = statement.query([scan_id, first, last])?;
    while let Some(row) = rows.next()? {
        visit(row.get_ref(0)?.as_str()?)?;
    }
    Ok(())
}

/// Planner bound: `rows_read` aggregate/index rows may not exceed
/// `planner_rows`, and cancellation is honoured at every checkpoint.
fn planner_check(
    cancelled: &mut dyn FnMut() -> bool,
    rows_read: u64,
    planner_rows: u64,
) -> Result<()> {
    if cancelled() {
        return Err(HealthWorkError::Cancelled.into());
    }
    if rows_read > planner_rows {
        return Err(HealthWorkError::ResourceExhausted.into());
    }
    Ok(())
}

impl Store {
    /// Resolve which scan tables and overlay layers a health request reads,
    /// without loading any graph row.
    pub fn resolve_health_input(
        &self,
        selector: HealthInputSelector<'_>,
    ) -> Result<HealthInputIdentity> {
        let connection = &self.connection;
        match selector {
            HealthInputSelector::CompletedSnapshot(snapshot_id) => {
                let mut layers = Vec::new();
                let base_scan_id = resolve_completed_layers(
                    connection,
                    snapshot_id,
                    &mut layers,
                    &mut BTreeSet::new(),
                )?;
                let (analysis_plan_id, analysis_input_digest) =
                    analysis_plan_identity(connection, &base_scan_id)?;
                Ok(HealthInputIdentity {
                    snapshot_id: Some(snapshot_id.to_owned()),
                    attempt_id: None,
                    base_scan_id,
                    layer_digest: layer_digest(&layers),
                    layers,
                    staging_fingerprint: None,
                    analysis_plan_id,
                    analysis_input_digest,
                })
            }
            HealthInputSelector::Attempt(attempt_id) => {
                // Mirror `Store::load_snapshot`: a promoted or completed scan
                // is addressed through its completed snapshot instead.
                if self.completed_snapshot(attempt_id)?.is_some() {
                    return self
                        .resolve_health_input(HealthInputSelector::CompletedSnapshot(attempt_id));
                }
                let scan = load_scan_record(connection, attempt_id)?;
                if scan.status == "completed"
                    && let Some(snapshot_id) = self.snapshot_id_for_scan_selection(attempt_id)?
                {
                    return self.resolve_health_input(HealthInputSelector::CompletedSnapshot(
                        &snapshot_id,
                    ));
                }
                let mut layers = Vec::new();
                if let Some(build_attempt_id) = self.current_build_attempt_id(attempt_id)? {
                    layers.push(HealthLayer::BuildDelta {
                        attempt_id: build_attempt_id,
                        base_scan_id: attempt_id.to_owned(),
                    });
                }
                layers.push(HealthLayer::Scan {
                    scan_id: attempt_id.to_owned(),
                });
                let (analysis_plan_id, analysis_input_digest) =
                    analysis_plan_identity(connection, attempt_id)?;
                Ok(HealthInputIdentity {
                    snapshot_id: None,
                    attempt_id: Some(attempt_id.to_owned()),
                    base_scan_id: attempt_id.to_owned(),
                    layer_digest: layer_digest(&layers),
                    layers,
                    staging_fingerprint: Some(staging_fingerprint(connection, &scan)?),
                    analysis_plan_id,
                    analysis_input_digest,
                })
            }
        }
    }

    /// Plan health execution ranges from SQL aggregates and sorted index
    /// scans only. No node, edge, site, or evidence record is materialized.
    pub fn health_range_plan(
        &self,
        identity: &HealthInputIdentity,
        limits: &HealthRangeLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<HealthRangePlan> {
        if !identity.is_plain() {
            bail!("health ranges can only be planned for a plain scan input");
        }
        if limits.per_range_work == 0 || limits.max_ranges == 0 || limits.planner_rows == 0 {
            bail!("health range limits must be positive");
        }
        let connection = &self.connection;
        let scan_id = identity.base_scan_id.as_str();
        let mut rows_read = 0_u64;
        let planner_rows = limits.planner_rows;

        let mut stats = HealthTargetStats::default();
        let mut kinds = connection.prepare(
            "SELECT kind, COUNT(*) FROM nodes WHERE scan_id=?1 GROUP BY kind ORDER BY kind",
        )?;
        for row in kinds.query_map([scan_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
        })? {
            let (kind, count) = row?;
            rows_read += 1;
            if SUBJECT_KINDS.contains(&kind.as_str()) {
                stats.subjects += count;
            }
            stats.nodes_by_kind.insert(kind, count);
        }
        planner_check(cancelled, rows_read, planner_rows)?;
        (stats.edges, stats.evidence) = connection.query_row(
            "SELECT (SELECT COUNT(*) FROM edges WHERE scan_id=?1),
                    (SELECT COUNT(*) FROM evidence WHERE scan_id=?1)",
            [scan_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        (stats.profiles, stats.go_profiles) = connection.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN json_extract(json, '$.language')='go' THEN 1 ELSE 0 END), 0)
               FROM profiles
              WHERE scan_id=?1",
            [scan_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        stats.go_module_nodes = connection.query_row(
            "SELECT COUNT(*) FROM nodes
              WHERE scan_id=?1 AND kind='module'
                AND json_extract(properties_json, '$.language')='go'",
            [scan_id],
            |row| row.get(0),
        )?;
        stats.ledger_incomplete_units = connection.query_row(
            "SELECT COUNT(*) FROM analysis_unit_ledger
              WHERE scan_id=?1 AND status<>'completed'",
            [scan_id],
            |row| row.get(0),
        )?;
        // Preserve exact planner row accounting (previously 1 aggregate tuple +
        // 4 individual scalar aggregate queries).
        rows_read += 5;
        planner_check(cancelled, rows_read, planner_rows)?;

        // Site targets are a JSON array without an index, so they are counted in
        // one pass. It charges the planner budget target by target, so an input
        // with more targets than the budget fails early.
        let mut site_targets = IdTable::default();
        let mut sites_of_target = Vec::<u64>::new();
        let site_facts = read_site_facts(
            connection,
            scan_id,
            &mut PlannerRowBudget {
                rows_read: &mut rows_read,
                limit: planner_rows,
                cancelled,
            },
            &mut |target_id| {
                let target = site_targets.insert(target_id)?;
                if target == sites_of_target.len() {
                    sites_of_target.push(0);
                }
                sites_of_target[target] += 1;
                Ok(())
            },
        )?;
        stats.sites = site_facts.sites;
        stats.targetless_sites = site_facts.targetless_sites;
        stats.manifest_sites = site_facts.manifest_sites;
        stats.site_targets = site_facts.targets;
        planner_check(cancelled, rows_read, planner_rows)?;

        let go_profile_cost = HEALTH_RANGE_ESTIMATE_PER_GO_PROFILE * stats.go_profiles;
        let cut_at = (limits.per_range_work / HEALTH_RANGE_ESTIMATE_SAFETY_DIVISOR).max(1);

        let mut subject_statement = connection.prepare(&format!(
            "SELECT id, rowid IN (
                    SELECT rowid FROM nodes
                     WHERE scan_id=?1 AND kind='file'
                       AND json_extract(properties_json, '$.language')='go')
               FROM nodes WHERE {} ORDER BY id",
            all_subjects_condition()
        ))?;
        let mut edge_statement = connection.prepare(
            "SELECT target, COUNT(*) FROM edges WHERE scan_id=?1
              GROUP BY target ORDER BY target",
        )?;
        let mut edges = CountCursor {
            rows: edge_statement.query([scan_id])?,
            current: None,
        };
        edges.advance()?;

        let mut ranges = Vec::<HealthRange>::new();
        let mut open: Option<HealthRange> = None;
        let mut subjects = subject_statement.query([scan_id])?;
        while let Some(row) = subjects.next()? {
            let id = row.get::<_, String>(0)?;
            let is_go_file = row.get::<_, bool>(1)?;
            rows_read += 1;
            if rows_read.is_multiple_of(4096) {
                planner_check(cancelled, rows_read, planner_rows)?;
            }
            let inbound_edges = edges.count_for(&id, &mut rows_read)?;
            let inbound_sites = site_targets
                .lookup(&id)
                .map_or(0, |target| sites_of_target[target]);
            let estimate = HEALTH_RANGE_ESTIMATE_PER_SUBJECT
                + HEALTH_RANGE_ESTIMATE_PER_EDGE * inbound_edges
                + HEALTH_RANGE_ESTIMATE_PER_SITE * inbound_sites
                + if is_go_file { go_profile_cost } else { 0 };
            let range = open.get_or_insert_with(|| HealthRange {
                index: ranges.len() as u32,
                first_subject_id: id.clone(),
                last_subject_id: id.clone(),
                subject_count: 0,
                inbound_edge_count: 0,
                inbound_site_count: 0,
                estimated_work: 0,
                split_reason: RangeSplitReason::Tail,
            });
            range.last_subject_id = id;
            range.subject_count += 1;
            range.inbound_edge_count += inbound_edges;
            range.inbound_site_count += inbound_sites;
            range.estimated_work += estimate;
            if range.estimated_work >= cut_at {
                let mut closed = open.take().expect("open range");
                closed.split_reason = RangeSplitReason::BudgetReached;
                ranges.push(closed);
                if ranges.len() > limits.max_ranges as usize {
                    return Err(HealthWorkError::ResourceExhausted.into());
                }
            }
        }
        // The planner used to merge the ordered targets with the subjects, and
        // its work is part of the output.
        if let Some(last) = open.as_ref().or(ranges.last()) {
            rows_read += (0..site_targets.len())
                .filter(|&target| site_targets.get(target) <= last.last_subject_id.as_str())
                .count() as u64;
        }
        if let Some(tail) = open.take() {
            ranges.push(tail);
            if ranges.len() > limits.max_ranges as usize {
                return Err(HealthWorkError::ResourceExhausted.into());
            }
        }
        planner_check(cancelled, rows_read, planner_rows)?;

        let mut plan = HealthRangePlan {
            contract_version: HEALTH_RANGE_PLAN_CONTRACT_VERSION.to_owned(),
            identity: identity.clone(),
            limits: *limits,
            stats,
            ranges,
            plan_digest: String::new(),
            planner_work_used: rows_read,
        };
        plan.plan_digest = health_range_plan_digest(&plan);
        Ok(plan)
    }

    /// Load the snapshot-wide context every range shares. Only profiles,
    /// coverage metadata, Go module identities, and the edges/sites that
    /// target Go modules are materialized. The scan must not have changed since
    /// it was planned.
    pub fn load_health_global_context(
        &self,
        plan: &HealthRangePlan,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<HealthGlobalInput> {
        let connection = &self.connection;
        let scan_id = plan.identity.base_scan_id.as_str();
        let mut work = WorkCounter::new(budget);
        let mut graph = load_graph_without_records(connection, scan_id, &mut work)?;
        // The scan and its coverage.
        work.charge_all(2)?;
        // Matrix entries (ids, languages, member profile ids) are a function of
        // the profile records alone; sites and edges only contribute phase
        // coverage that health never reads.
        refresh_profile_matrix(&mut graph, false);
        let profile_matrix = graph.profile_matrix;
        for entry in &profile_matrix.entries {
            work.charge()?;
            work.charge_all(entry.profile_ids.len())?;
        }

        let mut coverage_omitted_paths = Vec::new();
        let mut statement = connection.prepare(
            "SELECT path FROM file_coverage
              WHERE scan_id=?1 AND (skipped OR reason='unsupported_syntax')
              ORDER BY adapter, path",
        )?;
        let mut rows = statement.query([scan_id])?;
        while let Some(row) = rows.next()? {
            work.charge()?;
            coverage_omitted_paths.push(row.get::<_, String>(0)?);
        }
        drop(rows);

        let subject_languages = self.health_node_facts(scan_id)?.subject_languages.clone();
        work.charge_all(subject_languages.len())?;

        let go_module_nodes = work.select(
            connection,
            &NODES,
            // The sign keeps SQLite from walking all nodes in ID order instead.
            "scan_id=?1 AND kind='module'
                AND json_extract(properties_json, '$.language')='go'
              ORDER BY +id",
            [[scan_id]],
            node_record,
        )?;
        let mut go_package_edges = Vec::new();
        let mut go_candidate_sites = BTreeMap::<String, SiteRecord>::new();
        // A site is charged once for every chunk that has a target of it.
        for modules in go_module_nodes.chunks(SQL_BATCH_SIZE) {
            let module_ids = modules.iter().map(|node| &node.id).collect::<Vec<_>>();
            let module_ids = serde_json::to_string(&module_ids)?;
            let parameters = [[scan_id, module_ids.as_str()]];
            go_package_edges.append(&mut work.select(
                connection,
                &INBOUND_EDGES,
                "scan_id=?1 AND target IN (SELECT value FROM json_each(?2))",
                parameters,
                edge_record,
            )?);
            let sites = work.select(
                connection,
                &SITES,
                "scan_id=?1 AND resolution_status='candidates'
                    AND EXISTS (SELECT 1 FROM json_each(target_ids_json) AS target
                                 WHERE CAST(target.value AS TEXT)
                                       IN (SELECT value FROM json_each(?2)))",
                parameters,
                site_record,
            )?;
            go_candidate_sites.extend(sites.into_iter().map(|site| (site.id.clone(), site)));
        }
        go_package_edges.sort_by(|left, right| left.id.cmp(&right.id));

        let site_facts = match recorded_site_facts(connection, scan_id)? {
            Some(facts) => facts,
            None => visit_site_facts(connection, scan_id, &mut |_, _| Ok(()))?,
        };
        work.charge()?;
        let mut targetless_sites = site_facts.targetless;
        if site_facts.targetless_sites > 0 && !targetless_sites.dynamic {
            targetless_sites.dynamic = connection.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sites AS site
                      JOIN evidence AS item
                        ON item.scan_id=site.scan_id AND item.owner_type='site'
                       AND item.owner_id=site.id
                     WHERE site.scan_id=?1 AND json_array_length(site.target_ids_json)=0
                       AND json_extract(item.raw_json, '$.properties.occurrence_kind')='dynamic_import')",
                [scan_id],
                |row| row.get(0),
            )?;
        }
        work.charge()?;

        let ledger_incomplete_unit_count: u64 = connection.query_row(
            "SELECT COUNT(*) FROM analysis_unit_ledger WHERE scan_id=?1 AND status<>'completed'",
            [scan_id],
            |row| row.get(0),
        )?;
        let mut ledger_incomplete_units = Vec::new();
        let mut statement = connection.prepare(
            "SELECT unit_id, stage, chunk_id, status FROM analysis_unit_ledger
              WHERE scan_id=?1 AND status<>'completed'
              ORDER BY unit_id COLLATE BINARY, stage COLLATE BINARY, chunk_id COLLATE BINARY
              LIMIT 1024",
        )?;
        let mut rows = statement.query([scan_id])?;
        while let Some(row) = rows.next()? {
            work.charge()?;
            ledger_incomplete_units.push(HealthLedgerUnit {
                unit_id: row.get(0)?,
                stage: row.get(1)?,
                chunk_id: row.get(2)?,
                status: row.get(3)?,
            });
        }
        drop(rows);
        let analysis_dependency_coverage = if plan.identity.is_plain() {
            super::analysis_dependency_coverage::load_analysis_dependency_coverage(
                connection,
                scan_id,
                || work.charge(),
            )?
        } else {
            None
        };
        let work_used = work.used;
        Ok(HealthGlobalInput {
            scan: graph.scan,
            profiles: graph.profiles,
            profile_matrix,
            coverage: graph.coverage,
            coverage_omitted_paths,
            subject_languages,
            go_module_nodes,
            go_package_edges,
            go_candidate_sites: go_candidate_sites.into_values().collect(),
            targetless_sites,
            ledger_incomplete_units,
            ledger_incomplete_unit_count,
            analysis_dependency_coverage,
            work_used,
        })
    }

    /// Load one range: its subjects plus every edge and site that targets a
    /// subject in the range, whichever range the sources belong to. A
    /// [`HealthRangeReader`] loads several ranges of a plan with less reading.
    pub fn load_health_range(
        &self,
        plan: &HealthRangePlan,
        range: &HealthRange,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<HealthRangeInput> {
        let mut work = WorkCounter::new(budget);
        // Normally known from planning on this connection; reading the site
        // targets on a fresh connection is charged to this range like any other
        // row load.
        let scan_id = plan.identity.base_scan_id.as_str();
        if recorded_site_facts(&self.connection, scan_id)?.is_none() {
            read_site_facts(&self.connection, scan_id, &mut work, &mut |_| Ok(()))?;
        }
        let input =
            HealthRangeReader::new(self, plan).load(range, std::iter::empty(), &mut work)?;
        Ok(HealthRangeInput {
            work_used: work.used(),
            ..input
        })
    }

    /// Forget what planning and loading ranges left on this connection.
    pub fn release_health_facts(&self) -> Result<()> {
        self.health_node_facts.take();
        release_site_facts(&self.connection)
    }
}

pub(crate) struct WorkCounter<'b> {
    budget: &'b mut dyn HealthWorkBudget,
    used: u64,
}

impl<'b> WorkCounter<'b> {
    pub(crate) fn new(budget: &'b mut dyn HealthWorkBudget) -> Self {
        Self { budget, used: 0 }
    }

    pub(crate) fn charge(&mut self) -> Result<()> {
        charge(self)
    }

    pub(crate) fn charge_all(&mut self, rows: usize) -> Result<()> {
        (0..rows).try_for_each(|_| self.charge())
    }

    /// [`select_records`], charging every record before it is decoded.
    pub(crate) fn select<T, P: Params>(
        &mut self,
        connection: &Connection,
        table: &RecordTable,
        condition: &str,
        parameters: impl IntoIterator<Item = P>,
        decode: fn(RowCells<'_>) -> Result<T>,
    ) -> Result<Vec<T>> {
        select_records(connection, table, condition, parameters, |row| {
            self.charge()?;
            decode(row)
        })
    }

    pub(crate) fn used(&self) -> u64 {
        self.used
    }
}

/// Every step of a loader goes through the counter so the reported
/// `work_used` equals what the caller's budget was charged.
impl HealthWorkBudget for WorkCounter<'_> {
    fn step(&mut self) -> std::result::Result<(), HealthWorkError> {
        self.budget.step()?;
        self.used += 1;
        Ok(())
    }
}

/// Digest binding the plan to its input identity, limits, statistics, and
/// range boundaries.
#[must_use]
pub fn health_range_plan_digest(plan: &HealthRangePlan) -> String {
    let payload = json!({
        "contract_version": plan.contract_version,
        "identity": plan.identity,
        "limits": plan.limits,
        "ranges": plan.ranges,
        "stats": plan.stats,
    });
    sha256_hex(depgraph_protocol::canonical_json(&payload).as_bytes())
}

/// Split a range in half by its subject ids after an overrun.
///
/// The split is deterministic (median of the sorted subject ids) so an
/// interrupted run and a fresh run converge on identical range boundaries.
pub(crate) fn resplit_health_range(
    range: &HealthRange,
    subject_ids: &[&str],
    next_index: u32,
    depth: u8,
) -> Option<(HealthRange, HealthRange)> {
    if subject_ids.len() < 2 {
        return None;
    }
    let (left, right) = subject_ids.split_at(subject_ids.len() / 2);
    let half = |index, ids: &[&str]| HealthRange {
        index,
        first_subject_id: ids[0].to_owned(),
        last_subject_id: ids[ids.len() - 1].to_owned(),
        subject_count: ids.len() as u64,
        inbound_edge_count: range.inbound_edge_count / 2,
        inbound_site_count: range.inbound_site_count / 2,
        estimated_work: range.estimated_work / 2,
        split_reason: RangeSplitReason::ResplitAfterOverrun {
            parent: range.index,
            depth,
        },
    };
    Some((half(next_index, left), half(next_index + 1, right)))
}

/// Holds for the subjects of a scan between two ids.
pub(crate) fn subjects_condition() -> String {
    format!("scan_id=?1 AND kind IN {SUBJECT_KINDS_SQL} AND id BETWEEN ?2 AND ?3")
}

/// The edges, read through the index of their targets. Its name holds more than
/// a table, so it only fits [`RecordTable::select`].
pub(crate) const INBOUND_EDGES: RecordTable = RecordTable {
    name: "edges AS edge INDEXED BY edges_scan_target",
    ..EDGES
};

/// Holds for the edges to the subjects between two ids.
///
/// Non-subject node ids (modules, packages) can sort inside the interval; only
/// edges and sites that target a subject are part of a range, exactly as the
/// planner counts them.
pub(crate) fn inbound_edges_condition() -> String {
    format!(
        "edge.scan_id=?1 AND edge.target BETWEEN ?2 AND ?3
            AND EXISTS (SELECT 1 FROM nodes AS subject
                         WHERE subject.scan_id=edge.scan_id AND subject.id=edge.target
                           AND subject.kind IN {SUBJECT_KINDS_SQL})
          ORDER BY edge.id"
    )
}

#[cfg(test)]
fn load_health_range_inbound_edges_sql() -> String {
    INBOUND_EDGES.select(&inbound_edges_condition())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn load_health_range_edges_query_uses_edges_scan_target_index() -> Result<()> {
        let store = Store::open_in_memory()?;
        let sql = load_health_range_inbound_edges_sql();
        let plan = store
            .connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
            .query_map(["scan-1", "node:a", "node:z"], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(
            plan.iter()
                .any(|step| step.contains("SEARCH edge USING INDEX edges_scan_target")),
            "expected edges_scan_target seek in plan: {plan:?}"
        );
        assert!(
            !plan
                .iter()
                .any(|step| step.contains("sqlite_autoindex_edges_1")),
            "unexpected primary-key scan of edges in plan: {plan:?}"
        );
        Ok(())
    }

    #[test]
    fn health_range_plan_and_loaders_work_read_only_with_single_pass_projection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_path = temp.path().join("store.sqlite");
        let mut store = Store::open(&store_path)?;
        let scan_id = "scan-health-range";
        store.start_scan(scan_id, std::path::Path::new("/repo"), false)?;
        let events = vec![
            json!({
                "event": "scan_started",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 1,
                "root": "/repo",
                "project_code_executed": false,
                "safe_mode": true
            }),
            json!({
                "event": "profile_declared",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 2,
                "profile": {
                    "id": "go:default",
                    "language": "go",
                    "toolchain": "go 1.26",
                    "command": "scan",
                    "target": "linux",
                    "features": [],
                    "environment": {},
                    "properties": {}
                }
            }),
            json!({
                "event": "node_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 3,
                "node": {
                    "id": "mod:go",
                    "kind": "module",
                    "locator": "example.com/mod",
                    "display_name": "example.com/mod",
                    "properties": { "language": "go" }
                }
            }),
            json!({
                "event": "node_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 4,
                "node": {
                    "id": "file:a.go",
                    "kind": "file",
                    "locator": "a.go",
                    "display_name": "a.go",
                    "properties": { "language": "go" }
                }
            }),
            json!({
                "event": "node_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 5,
                "node": {
                    "id": "file:b.go",
                    "kind": "file",
                    "locator": "b.go",
                    "display_name": "b.go",
                    "properties": { "language": "go" }
                }
            }),
            json!({
                "event": "node_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 6,
                "node": {
                    "id": "unknown:missing",
                    "kind": "unknown_target",
                    "locator": "missing",
                    "display_name": "missing",
                    "properties": {}
                }
            }),
            json!({
                "event": "dependency_site",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 7,
                "site": {
                    "id": "site:1",
                    "source": "file:a.go",
                    "kind": "import",
                    "specifier": "./b",
                    "resolution_status": "resolved",
                    "target_ids": ["file:b.go"],
                    "profile_id": "go:default",
                    "precision": "exact",
                    "evidence": [{
                        "kind": "source",
                        "extractor": "go-static",
                        "extractor_version": "0.1.0",
                        "path": "a.go",
                        "start_line": 1,
                        "start_column": 1,
                        "end_line": 1,
                        "end_column": 10,
                        "detail": "dynamic import",
                        "properties": { "occurrence_kind": "dynamic_import" }
                    }]
                }
            }),
            json!({
                "event": "dependency_site",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 8,
                "site": {
                    "id": "site:go-cand",
                    "source": "file:a.go",
                    "kind": "module_requirement",
                    "specifier": "example.com/mod",
                    "resolution_status": "candidates",
                    "target_ids": ["mod:go"],
                    "profile_id": "go:default",
                    "precision": "heuristic",
                    "evidence": []
                }
            }),
            json!({
                "event": "dependency_site",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 9,
                "site": {
                    "id": "site:unresolved",
                    "source": "file:b.go",
                    "kind": "import",
                    "specifier": "missing",
                    "resolution_status": "unresolved",
                    "target_ids": ["unknown:missing"],
                    "profile_id": "go:default",
                    "precision": "exact",
                    "evidence": []
                }
            }),
            json!({
                "event": "edge_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 10,
                "edge": {
                    "id": "edge:1",
                    "site_id": "site:1",
                    "source": "file:a.go",
                    "target": "file:b.go",
                    "kind": "imports",
                    "phase": "source",
                    "environment": "default",
                    "profile_id": "go:default",
                    "resolution_status": "resolved",
                    "precision": "exact",
                    "generated": false,
                    "evidence": []
                }
            }),
            json!({
                "event": "edge_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 11,
                "edge": {
                    "id": "edge:go-mod",
                    "site_id": "site:go-cand",
                    "source": "file:a.go",
                    "target": "mod:go",
                    "kind": "depends_on",
                    "phase": "source",
                    "environment": "default",
                    "profile_id": "go:default",
                    "resolution_status": "candidates",
                    "precision": "heuristic",
                    "generated": false,
                    "evidence": []
                }
            }),
            json!({
                "event": "edge_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 12,
                "edge": {
                    "id": "edge:unresolved",
                    "site_id": "site:unresolved",
                    "source": "file:b.go",
                    "target": "unknown:missing",
                    "kind": "imports",
                    "phase": "source",
                    "environment": "default",
                    "profile_id": "go:default",
                    "resolution_status": "unresolved",
                    "precision": "exact",
                    "generated": false,
                    "evidence": []
                }
            }),
            json!({
                "event": "file_completed",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 13,
                "path": "a.go",
                "discovered_sites": 2,
                "emitted_sites": 2,
                "skipped": false
            }),
            json!({
                "event": "file_completed",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 14,
                "path": "b.go",
                "discovered_sites": 1,
                "emitted_sites": 1,
                "skipped": false
            }),
            json!({
                "event": "profile_completed",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 15,
                "profile_id": "go:default",
                "coverage": {
                    "profiles": 1,
                    "files_discovered": 2,
                    "files_analyzed": 2,
                    "files_skipped": 0,
                    "dependency_sites": 3,
                    "resolved": 1,
                    "candidates": 1,
                    "external": 0,
                    "unresolved": 1,
                    "unsupported_syntax": 0,
                    "project_code_executed": false,
                    "completeness": ["syntax-complete"],
                    "reasons": []
                }
            }),
            json!({
                "event": "scan_completed",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.1.0",
                "seq": 16,
                "coverage": {
                    "profiles": 1,
                    "files_discovered": 2,
                    "files_analyzed": 2,
                    "files_skipped": 0,
                    "dependency_sites": 3,
                    "resolved": 1,
                    "candidates": 1,
                    "external": 0,
                    "unresolved": 1,
                    "unsupported_syntax": 0,
                    "project_code_executed": false,
                    "completeness": ["syntax-complete"],
                    "reasons": []
                }
            }),
        ];
        let event_refs = events.iter().collect::<Vec<_>>();
        store.ingest_events(&event_refs)?;
        store.finish_scan(scan_id, "completed", None, true)?;
        let snapshot_id = store.current_snapshot_id()?.context("current snapshot")?;
        drop(store);

        let ro = Store::open_read_only(&store_path)?;
        let cache_size: i64 = ro
            .connection
            .query_row("PRAGMA cache_size", [], |row| row.get(0))?;
        let temp_store: i64 = ro
            .connection
            .query_row("PRAGMA temp_store", [], |row| row.get(0))?;
        assert_eq!(cache_size, -crate::STORE_READ_ONLY_CACHE_SIZE_KIB);
        assert_eq!(temp_store, 2);

        let limits = HealthRangeLimits {
            per_range_work: 100_000,
            max_ranges: 64,
            planner_rows: 100_000,
            max_resplit_depth: 4,
        };
        let identity =
            ro.resolve_health_input(HealthInputSelector::CompletedSnapshot(&snapshot_id))?;
        let plan_first = ro.health_range_plan(&identity, &limits, &mut || false)?;
        assert_eq!(plan_first.stats.sites, 3);
        assert_eq!(plan_first.stats.targetless_sites, 0);
        assert_eq!(plan_first.stats.manifest_sites, 1);
        assert_eq!(plan_first.stats.site_targets, 3);
        assert_eq!(plan_first.stats.go_profiles, 1);
        assert_eq!(plan_first.ranges.len(), 1);

        // Reusing the projection on the same connection yields identical work & digest.
        let plan_second = ro.health_range_plan(&identity, &limits, &mut || false)?;
        assert_eq!(plan_first.plan_digest, plan_second.plan_digest);
        assert_eq!(plan_first.planner_work_used, plan_second.planner_work_used);

        // Global context reuses temp.health_site_targets and matches a fresh connection.
        let mut budget_with_proj = CountingHealthWorkBudget::new(10_000);
        let global_with_proj = ro.load_health_global_context(&plan_first, &mut budget_with_proj)?;
        let ro_fresh = Store::open_read_only(&store_path)?;
        let mut budget_no_proj = CountingHealthWorkBudget::new(10_000);
        let global_no_proj =
            ro_fresh.load_health_global_context(&plan_first, &mut budget_no_proj)?;
        assert_eq!(
            global_with_proj.go_candidate_sites,
            global_no_proj.go_candidate_sites
        );
        assert_eq!(global_with_proj.go_candidate_sites.len(), 1);
        assert_eq!(global_with_proj.work_used, global_no_proj.work_used);

        // Range load returns inbound edge, inbound site, and dynamic_site_ids.
        let mut range_budget = CountingHealthWorkBudget::new(10_000);
        let range_input =
            ro.load_health_range(&plan_first, &plan_first.ranges[0], &mut range_budget)?;
        assert_eq!(range_input.subjects.len(), 2);
        assert_eq!(range_input.inbound_edges.len(), 1);
        assert_eq!(range_input.inbound_sites.len(), 1);
        assert!(range_input.dynamic_site_ids.contains("site:1"));

        // Budget exhaustion during projection rolls back cleanly without leaving temp tables.
        let ro_budget = Store::open_read_only(&store_path)?;
        let tight_limits = HealthRangeLimits {
            planner_rows: 8,
            ..limits
        };
        let err = ro_budget
            .health_range_plan(&identity, &tight_limits, &mut || false)
            .unwrap_err();
        assert_eq!(
            health_work_error(&err),
            Some(HealthWorkError::ResourceExhausted)
        );
        assert!(has_site_target_projection(&ro_budget.connection, scan_id)?.is_none());
        Ok(())
    }
}
