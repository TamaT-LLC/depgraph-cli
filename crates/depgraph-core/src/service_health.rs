use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    ops::Range,
    path::Path,
};

use depgraph_store::{
    CoverageRecord, GraphSnapshot, HealthInputIdentity, HealthInputSelector, HealthRangeLimits,
    NodeRecord, ScanRecord, Store,
};
use sha2::{Digest as _, Sha256};

use crate::DepgraphResourceLimit;

fn saturating_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[path = "service_health_collection.rs"]
mod collection;
use collection::{CollectedFindings, FindingCollector, FindingSelection};

use crate::{
    CancellationToken,
    bounded_query::{QueryFailureClass, read_bounded_repository_file},
    health::{
        AuditAnalysisOptions, AuditComparability, CollectionIdentity, Confidence, FindingBlocker,
        FindingKind, HEALTH_ANALYZER_VERSION, HEALTH_FINDING_CONTRACT_VERSION, HealthAnalysisError,
        HealthFinding, HealthFindingDetail, HotspotAnalysisError, HotspotLayerAvailability,
        HotspotWeights, ManifestIdentity, NewBoundaryViolations, Severity,
        analyze_changed_code_with_boundary_ids_cancellable, analyze_dependencies_cancellable,
        analyze_unused_cancellable, collection_digest,
        contract::collection_digest_with_policy,
        finding_fingerprint,
        hotspot::{HotspotEdges, rank_hotspots},
        is_hotspot_subject_kind, python_manifest,
        range_checkpoint::HealthRangeCheckpointStore,
        ranged::{
            HealthRangeDiagnostics, RangeOrder, RangedHealthError, RangedUnusedOptions,
            analyze_dependencies_ranged, analyze_unused_ranged_to, load_dependency_projection,
        },
    },
    impact::{
        GitChangedSet, indexed_paths, is_resource_exhausted, map_changed_set_cancellable,
        read_git_changed_set_cancellable, read_git_churn_cancellable,
    },
    partial_snapshot::load_hotspot_records,
    query::InteractiveQueryWindow,
    service::{
        DepgraphService, DepgraphServiceError, DepgraphServiceResult, RepositoryRelativePath,
        ResolvedSnapshotId, SnapshotLocator, SnapshotReadRequest,
    },
    service_artifacts::preflight_policy_work_with_limit,
    service_graph::load_pinned_snapshot,
    service_limits::{
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        MAX_HEALTH_BLOCKERS_PER_FINDING, MAX_HEALTH_CHURN_COMMITS, MAX_HEALTH_EVIDENCE_PER_FINDING,
        MAX_HEALTH_FILTER_ITEMS, MAX_HEALTH_FINDINGS, MAX_HEALTH_MANIFEST_BYTES,
        MAX_HEALTH_MANIFESTS, MAX_HEALTH_PLANNER_ROWS, MAX_HEALTH_RANGE_CHECKPOINT_BYTES,
        MAX_HEALTH_RANGE_RESPLIT_DEPTH, MAX_HEALTH_RANGES, MAX_HEALTH_REMEDIATIONS_PER_FINDING,
        MAX_HEALTH_SUPPRESSIONS_PER_FINDING, MAX_HEALTH_TOTAL_MANIFEST_BYTES,
        MAX_HEALTH_UNDECLARING_MANIFESTS, MAX_HOTSPOT_PATH_BYTES,
        MAX_HOTSPOT_PREPROCESSING_WORK_ITEMS, MAX_HOTSPOT_SUBJECTS,
    },
};

use crate::{
    policy::PolicyConfig,
    policy_engine::{
        evaluate_new_boundary_violations_cancellable, is_policy_evaluation_cancelled,
        is_policy_evaluation_resource_exhausted,
    },
};

const MAX_GIT_REF_BYTES: usize = 256;

/// The unchanged per-phase / per-range health budget and the caps around it.
///
/// `per_range_work` is [`MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS`], the
/// same constant that bounded the whole-snapshot path; the ranged path applies
/// it to the planner, the snapshot-wide context, every range, the dependency
/// projection, and dependency matching separately.
#[must_use]
pub const fn health_range_limits() -> HealthRangeLimits {
    HealthRangeLimits {
        per_range_work: MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS as u64,
        max_ranges: MAX_HEALTH_RANGES,
        planner_rows: MAX_HEALTH_PLANNER_ROWS,
        max_resplit_depth: MAX_HEALTH_RANGE_RESPLIT_DEPTH,
    }
}

#[derive(Clone, Debug)]
pub struct HealthSummaryRequest {
    kinds: Option<Vec<FindingKind>>,
    allow_partial: bool,
}

impl HealthSummaryRequest {
    pub fn try_new(mut kinds: Option<Vec<FindingKind>>) -> DepgraphServiceResult<Self> {
        if let Some(kinds) = &mut kinds {
            if kinds.is_empty()
                || kinds.len() > MAX_HEALTH_FILTER_ITEMS
                || kinds.iter().any(|kind| !kind.is_snapshot_scoped())
            {
                return Err(DepgraphServiceError::InvalidInput);
            }
            kinds.sort_unstable();
            kinds.dedup();
        }
        Ok(Self {
            kinds,
            allow_partial: false,
        })
    }

    /// Opt into the partial view: when some health ranges failed after
    /// re-splitting, return the findings of the completed ranges with an
    /// `incomplete_coverage` blocker on every finding instead of failing.
    #[must_use]
    pub const fn with_allow_partial(mut self, allow_partial: bool) -> Self {
        self.allow_partial = allow_partial;
        self
    }

    #[must_use]
    pub fn kinds(&self) -> Option<&[FindingKind]> {
        self.kinds.as_deref()
    }

    #[must_use]
    pub const fn allow_partial(&self) -> bool {
        self.allow_partial
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct HealthCoverageOverview {
    pub completeness: Vec<String>,
    pub files_skipped: u64,
    pub unresolved: u64,
    pub candidates: u64,
}

#[derive(Clone, Debug)]
pub struct HealthSummaryResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    collection_digest: String,
    manifest_digest: Option<String>,
    counts_by_kind: BTreeMap<String, u64>,
    counts_by_confidence: BTreeMap<String, u64>,
    coverage: HealthCoverageOverview,
    diagnostics: HealthRangeDiagnostics,
}

impl HealthSummaryResult {
    /// How the collection was executed: ranges, per-phase work, checkpoints.
    #[must_use]
    pub const fn diagnostics(&self) -> &HealthRangeDiagnostics {
        &self.diagnostics
    }

    /// `true` only for the opt-in partial view of an incomplete range set.
    #[must_use]
    pub const fn partial(&self) -> bool {
        self.diagnostics.partial
    }

    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub fn collection_digest(&self) -> &str {
        &self.collection_digest
    }

    #[must_use]
    pub fn manifest_digest(&self) -> Option<&str> {
        self.manifest_digest.as_deref()
    }

    #[must_use]
    pub const fn counts_by_kind(&self) -> &BTreeMap<String, u64> {
        &self.counts_by_kind
    }

    #[must_use]
    pub const fn counts_by_confidence(&self) -> &BTreeMap<String, u64> {
        &self.counts_by_confidence
    }

    #[must_use]
    pub const fn coverage(&self) -> &HealthCoverageOverview {
        &self.coverage
    }
}

#[derive(Clone, Debug)]
pub struct HealthFindingsRequest {
    kinds: Vec<FindingKind>,
    severities: Vec<Severity>,
    confidences: Vec<Confidence>,
    limit: usize,
    allow_partial: bool,
}

impl HealthFindingsRequest {
    pub fn try_new(
        mut kinds: Vec<FindingKind>,
        mut severities: Vec<Severity>,
        mut confidences: Vec<Confidence>,
        limit: usize,
    ) -> DepgraphServiceResult<Self> {
        if kinds.len() > MAX_HEALTH_FILTER_ITEMS
            || severities.len() > MAX_HEALTH_FILTER_ITEMS
            || confidences.len() > MAX_HEALTH_FILTER_ITEMS
            || kinds.iter().any(|kind| !kind.is_snapshot_scoped())
            || !(1..=MAX_HEALTH_FINDINGS).contains(&limit)
        {
            return Err(DepgraphServiceError::InvalidInput);
        }
        kinds.sort_unstable();
        kinds.dedup();
        severities.sort_unstable();
        severities.dedup();
        confidences.sort_unstable();
        confidences.dedup();
        Ok(Self {
            kinds,
            severities,
            confidences,
            limit,
            allow_partial: false,
        })
    }

    /// See [`HealthSummaryRequest::with_allow_partial`].
    #[must_use]
    pub const fn with_allow_partial(mut self, allow_partial: bool) -> Self {
        self.allow_partial = allow_partial;
        self
    }

    #[must_use]
    pub fn kinds(&self) -> &[FindingKind] {
        &self.kinds
    }

    #[must_use]
    pub const fn allow_partial(&self) -> bool {
        self.allow_partial
    }

    #[must_use]
    pub fn severities(&self) -> &[Severity] {
        &self.severities
    }

    #[must_use]
    pub fn confidences(&self) -> &[Confidence] {
        &self.confidences
    }

    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }
}

#[derive(Clone, Debug)]
pub struct HealthFindingsResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    collection_digest: String,
    manifest_digest: Option<String>,
    findings: Vec<HealthFinding>,
    diagnostics: HealthRangeDiagnostics,
}

impl HealthFindingsResult {
    #[must_use]
    pub const fn diagnostics(&self) -> &HealthRangeDiagnostics {
        &self.diagnostics
    }

    #[must_use]
    pub const fn partial(&self) -> bool {
        self.diagnostics.partial
    }

    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub fn collection_digest(&self) -> &str {
        &self.collection_digest
    }

    #[must_use]
    pub fn manifest_digest(&self) -> Option<&str> {
        self.manifest_digest.as_deref()
    }

    #[must_use]
    pub fn findings(&self) -> &[HealthFinding] {
        &self.findings
    }
}

#[derive(Clone, Debug)]
pub struct HealthFindingGetRequest {
    finding_id: String,
}

impl HealthFindingGetRequest {
    pub fn try_new(finding_id: impl Into<String>) -> DepgraphServiceResult<Self> {
        let finding_id = finding_id.into();
        if !finding_id.starts_with("finding:sha256:")
            || finding_id.len() > 160
            || finding_id.chars().any(char::is_control)
        {
            return Err(DepgraphServiceError::InvalidInput);
        }
        Ok(Self { finding_id })
    }

    #[must_use]
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }
}

#[derive(Clone, Debug)]
pub struct HealthAuditRequest {
    changed_ref: String,
    base_snapshot: Option<String>,
}

impl HealthAuditRequest {
    pub fn try_new(
        changed_ref: impl Into<String>,
        base_snapshot: Option<String>,
    ) -> DepgraphServiceResult<Self> {
        let changed_ref = changed_ref.into();
        if !valid_git_ref(&changed_ref) {
            return Err(DepgraphServiceError::InvalidInput);
        }
        if let Some(base) = &base_snapshot
            && (base.is_empty() || base.len() > 256 || base.chars().any(char::is_control))
        {
            return Err(DepgraphServiceError::InvalidInput);
        }
        Ok(Self {
            changed_ref,
            base_snapshot,
        })
    }
}

#[derive(Clone, Debug)]
pub struct PinnedHealthSnapshot {
    id: ResolvedSnapshotId,
    snapshot: std::sync::Arc<GraphSnapshot>,
}

impl PinnedHealthSnapshot {
    #[must_use]
    pub const fn id(&self) -> &ResolvedSnapshotId {
        &self.id
    }

    #[must_use]
    pub fn snapshot(&self) -> &GraphSnapshot {
        &self.snapshot
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.snapshot.scan.id
    }
}

#[derive(Clone, Debug)]
pub struct HealthAuditReadScope {
    after: PinnedHealthSnapshot,
    before: Option<PinnedHealthSnapshot>,
    changed_set: GitChangedSet,
    changed_set_digest: String,
    comparability: AuditComparability,
    new_boundary_violations: NewBoundaryViolations,
    policy_config_digest: String,
}

impl HealthAuditReadScope {
    #[must_use]
    pub const fn after(&self) -> &PinnedHealthSnapshot {
        &self.after
    }

    #[must_use]
    pub const fn before(&self) -> Option<&PinnedHealthSnapshot> {
        self.before.as_ref()
    }

    #[must_use]
    pub fn comparable_pair(&self) -> Option<(&PinnedHealthSnapshot, &PinnedHealthSnapshot)> {
        self.before.as_ref().map(|before| (before, &self.after))
    }

    #[must_use]
    pub fn changed_oid(&self) -> &str {
        &self.changed_set.head
    }

    #[must_use]
    pub fn policy_config_digest(&self) -> &str {
        &self.policy_config_digest
    }

    #[must_use]
    pub const fn comparability(&self) -> &AuditComparability {
        &self.comparability
    }
}

#[derive(Clone, Debug)]
pub struct HealthAuditResult {
    after_snapshot_id: ResolvedSnapshotId,
    before_snapshot_id: Option<ResolvedSnapshotId>,
    changed_oid: String,
    collection_digest: String,
    findings: Vec<HealthFinding>,
}

impl HealthAuditResult {
    #[must_use]
    pub const fn after_snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.after_snapshot_id
    }

    #[must_use]
    pub const fn before_snapshot_id(&self) -> Option<&ResolvedSnapshotId> {
        self.before_snapshot_id.as_ref()
    }

    #[must_use]
    pub fn changed_oid(&self) -> &str {
        &self.changed_oid
    }

    #[must_use]
    pub fn collection_digest(&self) -> &str {
        &self.collection_digest
    }

    #[must_use]
    pub fn findings(&self) -> &[HealthFinding] {
        &self.findings
    }
}

#[derive(Clone, Debug)]
pub struct HealthHotspotsRequest {
    churn_commit_limit: u32,
    churn_path_filter: Vec<String>,
    weights: HotspotWeights,
    path_prefixes: Vec<String>,
    node_kinds: Vec<String>,
}

/// Validate repository-relative hotspot paths and return them sorted and
/// deduplicated so equivalent requests share one identity.
fn normalize_hotspot_paths(paths: Vec<String>) -> DepgraphServiceResult<Vec<String>> {
    if paths.len() > MAX_HEALTH_FILTER_ITEMS {
        return Err(DepgraphServiceError::InvalidInput);
    }
    let mut normalized = paths
        .into_iter()
        .map(|path| {
            if path.len() > MAX_HOTSPOT_PATH_BYTES || path.chars().any(char::is_control) {
                return Err(DepgraphServiceError::InvalidInput);
            }
            RepositoryRelativePath::parse(&path)
                .map(|normalized| normalized.as_str().to_owned())
                .map_err(|_| DepgraphServiceError::InvalidInput)
        })
        .collect::<DepgraphServiceResult<Vec<_>>>()?;
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

/// Directory-boundary prefix match: `src/lib` matches `src/lib` and
/// `src/lib/a.rs`, never `src/library.rs`.
fn path_has_directory_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl HealthHotspotsRequest {
    pub fn try_new(
        churn_commit_limit: u32,
        churn_path_filter: Vec<String>,
        weights: HotspotWeights,
    ) -> DepgraphServiceResult<Self> {
        if weights.validate().is_err()
            || !(1..=MAX_HEALTH_CHURN_COMMITS).contains(&churn_commit_limit)
        {
            return Err(DepgraphServiceError::InvalidInput);
        }
        Ok(Self {
            churn_commit_limit,
            churn_path_filter: normalize_hotspot_paths(churn_path_filter)?,
            weights,
            path_prefixes: Vec::new(),
            node_kinds: Vec::new(),
        })
    }

    /// Restrict the returned findings without changing how they are scored.
    ///
    /// Unlike `churn_path_filter`, which only narrows the Git churn input,
    /// these filters apply after every candidate is scored, so normalization,
    /// finding IDs, and fingerprints stay those of the complete ranking. An
    /// empty list means "no restriction" for that dimension.
    pub fn with_result_filter(
        mut self,
        path_prefixes: Vec<String>,
        mut node_kinds: Vec<String>,
    ) -> DepgraphServiceResult<Self> {
        if node_kinds.len() > MAX_HEALTH_FILTER_ITEMS
            || node_kinds.iter().any(|kind| !is_hotspot_subject_kind(kind))
        {
            return Err(DepgraphServiceError::InvalidInput);
        }
        node_kinds.sort();
        node_kinds.dedup();
        self.path_prefixes = normalize_hotspot_paths(path_prefixes)?;
        self.node_kinds = node_kinds;
        Ok(self)
    }

    #[must_use]
    pub const fn churn_commit_limit(&self) -> u32 {
        self.churn_commit_limit
    }

    #[must_use]
    pub fn churn_path_filter(&self) -> &[String] {
        &self.churn_path_filter
    }

    #[must_use]
    pub const fn weights(&self) -> HotspotWeights {
        self.weights
    }

    #[must_use]
    pub fn path_prefixes(&self) -> &[String] {
        &self.path_prefixes
    }

    #[must_use]
    pub fn node_kinds(&self) -> &[String] {
        &self.node_kinds
    }

    fn keeps_subject(&self, subject_kind: &str, path: Option<&str>) -> bool {
        let kind_matches =
            self.node_kinds.is_empty() || self.node_kinds.iter().any(|kind| kind == subject_kind);
        let path_matches = self.path_prefixes.is_empty()
            || path.is_some_and(|path| {
                self.path_prefixes
                    .iter()
                    .any(|prefix| path_has_directory_prefix(path, prefix))
            });
        kind_matches && path_matches
    }
}

#[derive(Clone, Debug)]
pub struct HealthHotspotsResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    collection_digest: String,
    findings: Vec<HealthFinding>,
}

impl HealthHotspotsResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub fn collection_digest(&self) -> &str {
        &self.collection_digest
    }

    #[must_use]
    pub fn findings(&self) -> &[HealthFinding] {
        &self.findings
    }
}

/// Some of the ranked hotspots, and what counts all of them.
#[derive(Clone, Debug)]
pub struct HealthHotspotsPageResult {
    /// With only the findings of the page, but the digest of all findings.
    page: HealthHotspotsResult,
    offset: usize,
    total: usize,
    confidence: Confidence,
}

impl HealthHotspotsPageResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        self.page.snapshot_id()
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        self.page.scan_id()
    }

    #[must_use]
    pub fn collection_digest(&self) -> &str {
        self.page.collection_digest()
    }

    #[must_use]
    pub fn window(&self) -> InteractiveQueryWindow<'_, HealthFinding> {
        InteractiveQueryWindow {
            items: &self.page.findings,
            offset: self.offset,
            total: self.total,
        }
    }

    /// The confidence of every finding, also of those outside the page.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }
}

impl DepgraphService {
    pub fn health_summary(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &HealthSummaryRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthSummaryResult> {
        let snapshot_id = snapshot_request.snapshot_id().clone();
        let collected = self.collect_snapshot_scoped_request(
            snapshot_request,
            FindingSelection::Summary(request.kinds.as_deref()),
            request.allow_partial,
            cancellation,
        )?;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let collection_digest = collected.findings.ids.digest(
            &CollectionIdentity {
                snapshot_ids: vec![snapshot_id.as_str().to_owned()],
                manifest_digest: collected.manifest_digest.clone(),
                changed_oid: None,
                changed_set_digest: None,
                churn_start_oid: None,
                churn_commit_limit: None,
                churn_path_filter: Vec::new(),
                hotspot_weights: None,
                hotspot_path_prefixes: Vec::new(),
                hotspot_node_kinds: Vec::new(),
                partial_ranges: collected.diagnostics.partial_range_status(),
            },
            cancellation,
        )?;
        Ok(HealthSummaryResult {
            snapshot_id,
            scan_id: collected.scan_id,
            collection_digest,
            manifest_digest: collected.manifest_digest,
            counts_by_kind: collected.findings.counts_by_kind,
            counts_by_confidence: collected.findings.counts_by_confidence,
            coverage: HealthCoverageOverview {
                completeness: collected.coverage.completeness,
                files_skipped: collected.coverage.files_skipped,
                unresolved: collected.coverage.unresolved,
                candidates: collected.coverage.candidates,
            },
            diagnostics: collected.diagnostics,
        })
    }

    pub fn health_findings(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &HealthFindingsRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthFindingsResult> {
        let snapshot_id = snapshot_request.snapshot_id().clone();
        let collected = self.collect_snapshot_scoped_request(
            snapshot_request,
            FindingSelection::List(request),
            request.allow_partial,
            cancellation,
        )?;
        let findings = collected.findings.findings;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let ids = findings
            .iter()
            .map(|finding| finding.id.clone())
            .collect::<Vec<_>>();
        let collection_digest = collection_digest(
            &CollectionIdentity {
                snapshot_ids: vec![snapshot_id.as_str().to_owned()],
                manifest_digest: collected.manifest_digest.clone(),
                changed_oid: None,
                changed_set_digest: None,
                churn_start_oid: None,
                churn_commit_limit: None,
                churn_path_filter: Vec::new(),
                hotspot_weights: None,
                hotspot_path_prefixes: Vec::new(),
                hotspot_node_kinds: Vec::new(),
                partial_ranges: collected.diagnostics.partial_range_status(),
            },
            &ids,
        );
        Ok(HealthFindingsResult {
            snapshot_id,
            scan_id: collected.scan_id,
            collection_digest,
            manifest_digest: collected.manifest_digest,
            findings,
            diagnostics: collected.diagnostics,
        })
    }

    /// Collect the snapshot-scoped findings of `snapshot_request`.
    ///
    /// Plain inputs (one scan layer, no overlays) are planned and analyzed in
    /// bounded store ranges without materializing the graph; layered inputs
    /// (build deltas, runtime sessions, semantic no-op overlays) keep the
    /// whole-snapshot path so overlay semantics stay exactly as before.
    fn collect_snapshot_scoped_request(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        selection: FindingSelection<'_>,
        allow_partial: bool,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<SnapshotScopedCollection> {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let limits = health_range_limits();
        let root = self.config().canonical_root().to_path_buf();
        let checkpoints = HealthRangeCheckpointStore::open(
            self.config().store_path(),
            MAX_HEALTH_RANGE_CHECKPOINT_BYTES,
        )
        .ok();
        let snapshot_id = snapshot_request.snapshot_id().clone();
        let cancellation_check = cancellation.clone();
        // Identity, plan, and every range load share one read transaction so
        // the plan digest can never describe a different store state than the
        // rows it was cut from.
        let collected = snapshot_request.store().interruptible_read(
            move || cancellation_check.is_cancelled(),
            |store| {
                let identity = store.resolve_health_input(match snapshot_id.attempt_id() {
                    Some(attempt_id) => HealthInputSelector::Attempt(attempt_id),
                    None => HealthInputSelector::CompletedSnapshot(snapshot_id.as_str()),
                })?;
                if !identity.is_plain() {
                    return Ok(Err(identity));
                }
                let collected = collect_ranged(
                    store,
                    &identity,
                    &root,
                    selection,
                    RangedUnusedOptions {
                        limits,
                        maximum_findings: MAX_HEALTH_FINDINGS,
                        allow_partial,
                        order: RangeOrder::Forward,
                        checkpoints,
                        progress: None,
                    },
                    cancellation,
                );
                // What planning and loading kept for this request; a failure to
                // drop it only costs memory until the store closes.
                let _ = store.release_health_facts();
                Ok(Ok(collected))
            },
        );
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        match collected.map_err(DepgraphServiceError::store_operation)? {
            Ok(collected) => collected,
            // Layered inputs (build deltas, runtime sessions, semantic no-op
            // overlays) keep the whole-snapshot path so overlay semantics stay
            // exactly as before.
            Err(identity) => {
                let snapshot = load_pinned_snapshot(snapshot_request, cancellation)?;
                collect_snapshot_scoped(
                    &snapshot,
                    self.config().canonical_root(),
                    selection,
                    HealthRangeDiagnostics::whole_snapshot(identity.layers, limits.per_range_work),
                    cancellation,
                )
            }
        }
    }

    pub fn health_finding_get(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &HealthFindingGetRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthFindingDetail> {
        let result = self.collect_snapshot_scoped_request(
            snapshot_request,
            FindingSelection::Detail(&request.finding_id),
            false,
            cancellation,
        )?;
        let Some(finding) = result
            .findings
            .findings
            .into_iter()
            .find(|finding| finding.id == request.finding_id)
        else {
            return Err(DepgraphServiceError::InvalidInput);
        };
        Ok(HealthFindingDetail {
            finding,
            input_scope: crate::health::FindingKindScope::SnapshotScoped,
        })
    }

    pub fn start_health_audit_scope(
        &self,
        after_request: &mut SnapshotReadRequest,
        request: &HealthAuditRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthAuditReadScope> {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        // Read and evaluate policy once while opening the scope.  The
        // resulting boundary IDs remain stable even if repository config is
        // edited before a caller consumes the pinned scope.
        let policy = self.read_policy_config(cancellation)?;
        let policy_config_digest = crate::health::health_policy_config_digest(&policy)
            .map_err(|_| DepgraphServiceError::Internal)?;
        let after_id = after_request.snapshot_id().clone();
        let after = load_pinned_snapshot(after_request, cancellation)?;
        let changed_set = read_git_changed_set_cancellable(
            self.config().canonical_root(),
            &request.changed_ref,
            || cancellation.is_cancelled(),
        )
        .map_err(|error| map_git_query_error(&error, cancellation))?;
        let changed_set_digest = changed_set_digest(&changed_set);
        let worktree_dirty = changed_set
            .changes
            .iter()
            .any(|change| change.sources.iter().any(|source| source == "worktree"))
            || after.scan.source_revision.as_deref() != Some(changed_set.head.as_str());
        let mut comparability = AuditComparability {
            worktree_dirty,
            ..AuditComparability::default()
        };
        let before = resolve_before_snapshot(
            after_request,
            request.base_snapshot.as_deref(),
            &changed_set.merge_base,
            &mut comparability,
            cancellation,
        )?;
        if let Some(before) = &before {
            compare_health_provenance(
                &before.snapshot.scan,
                &after.scan,
                &policy_config_digest,
                HEALTH_ANALYZER_VERSION,
                HEALTH_FINDING_CONTRACT_VERSION,
                &mut comparability,
            );
            comparability.profile_matrix_changed = before.snapshot.profile_matrix.schema_version
                != after.profile_matrix.schema_version
                || profile_matrix_identities(&before.snapshot, cancellation)?
                    != profile_matrix_identities(&after, cancellation)?
                || profile_identities(&before.snapshot, cancellation)?
                    != profile_identities(&after, cancellation)?;
            comparability.coverage_retreated = completeness_rank(&after.coverage.completeness)
                < completeness_rank(&before.snapshot.coverage.completeness);
        } else {
            comparability.missing_base = true;
        }
        let after = PinnedHealthSnapshot {
            id: after_id,
            snapshot: after,
        };
        let new_boundary_violations =
            evaluate_audit_boundary_violations(&policy, before.as_ref(), &after, cancellation)?;
        Ok(HealthAuditReadScope {
            after,
            before,
            changed_set,
            changed_set_digest,
            comparability,
            new_boundary_violations,
            policy_config_digest,
        })
    }

    pub fn health_audit(
        &self,
        scope: &HealthAuditReadScope,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthAuditResult> {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let mut changed_nodes = BTreeSet::new();
        let mut changed_node_paths = BTreeMap::new();
        let before_for_blast = scope
            .before
            .as_ref()
            .filter(|_| !scope.comparability.base_mismatch);
        for snapshot in std::iter::once(scope.after.snapshot())
            .chain(before_for_blast.map(PinnedHealthSnapshot::snapshot))
        {
            let mut cancelled = || cancellation.is_cancelled();
            let mappings =
                map_changed_set_cancellable(snapshot, &scope.changed_set, &mut cancelled).map_err(
                    |error| {
                        if let Some((limit, maximum)) = crate::impact::resource_limit(&error) {
                            DepgraphServiceError::resource_limit(limit, maximum, None)
                        } else if is_resource_exhausted(&error) {
                            DepgraphServiceError::ResourceExhausted
                        } else if cancellation.is_cancelled() {
                            DepgraphServiceError::Cancelled
                        } else {
                            DepgraphServiceError::graph_query(error)
                        }
                    },
                )?;
            for mapping in mappings {
                let path = mapping.change.new_path.or(mapping.change.old_path);
                for node_id in mapping.new_node_ids.iter().chain(&mapping.old_node_ids) {
                    if let Some(path) = &path {
                        changed_node_paths
                            .entry(node_id.clone())
                            .or_insert_with(|| path.clone());
                    }
                }
                changed_nodes.extend(mapping.new_node_ids);
                changed_nodes.extend(mapping.old_node_ids);
                changed_nodes.extend(mapping.correlated_node_ids);
            }
        }
        let changed_nodes = changed_nodes.into_iter().collect::<Vec<_>>();
        let changed_paths = indexed_paths(&scope.changed_set, || Ok(()))
            .map_err(DepgraphServiceError::graph_query)?;
        let findings = bound_findings(
            analyze_changed_code_with_boundary_ids_cancellable(
                scope.after.snapshot(),
                scope.before.as_ref().map(PinnedHealthSnapshot::snapshot),
                &changed_nodes,
                &scope.comparability,
                AuditAnalysisOptions {
                    changed_paths: &changed_paths,
                    changed_node_paths: &changed_node_paths,
                    new_boundary_violations: &scope.new_boundary_violations,
                    maximum_findings: MAX_HEALTH_FINDINGS,
                    maximum_work: MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
                },
                || cancellation.is_cancelled(),
            )
            .map_err(map_health_analysis_error)?,
        )?;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let mut snapshot_ids = Vec::with_capacity(2);
        if let Some(before) = &scope.before {
            snapshot_ids.push(before.id.as_str().to_owned());
        }
        snapshot_ids.push(scope.after.id.as_str().to_owned());
        let ids = findings
            .iter()
            .map(|finding| finding.id.clone())
            .collect::<Vec<_>>();
        Ok(HealthAuditResult {
            after_snapshot_id: scope.after.id.clone(),
            before_snapshot_id: scope.before.as_ref().map(|before| before.id.clone()),
            changed_oid: scope.changed_set.head.clone(),
            collection_digest: collection_digest_with_policy(
                &CollectionIdentity {
                    snapshot_ids,
                    manifest_digest: None,
                    changed_oid: Some(scope.changed_set.head.clone()),
                    changed_set_digest: Some(scope.changed_set_digest.clone()),
                    churn_start_oid: None,
                    churn_commit_limit: None,
                    churn_path_filter: Vec::new(),
                    hotspot_weights: None,
                    hotspot_path_prefixes: Vec::new(),
                    hotspot_node_kinds: Vec::new(),
                    partial_ranges: None,
                },
                &ids,
                &scope.policy_config_digest,
            ),
            findings,
        })
    }

    pub fn health_hotspots(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &HealthHotspotsRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthHotspotsResult> {
        self.health_hotspots_page(snapshot_request, request, 0..usize::MAX, cancellation)
            .map(|ranked| ranked.page)
    }

    /// The findings of [`Self::health_hotspots`] with these ranks.
    pub fn health_hotspots_page(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &HealthHotspotsRequest,
        ranks: Range<usize>,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthHotspotsPageResult> {
        request
            .weights
            .validate()
            .map_err(|_| DepgraphServiceError::InvalidInput)?;
        let snapshot_id = snapshot_request.snapshot_id().clone();
        if let Some(records) = load_hotspot_records(snapshot_request, cancellation)? {
            return self.hotspots_of(
                (snapshot_id, records.scan_id),
                &records.subjects,
                &records.edges,
                // Every node counts, also those that were not read.
                MAX_HOTSPOT_PREPROCESSING_WORK_ITEMS.saturating_sub(records.other_nodes),
                request,
                ranks,
                cancellation,
            );
        }
        let snapshot = load_pinned_snapshot(snapshot_request, cancellation)?;
        self.hotspots_of(
            (snapshot_id, snapshot.scan.id.clone()),
            &snapshot.nodes,
            &*snapshot,
            MAX_HOTSPOT_PREPROCESSING_WORK_ITEMS,
            request,
            ranks,
            cancellation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn hotspots_of(
        &self,
        (snapshot_id, scan_id): (ResolvedSnapshotId, String),
        nodes: &[NodeRecord],
        edges: &impl HotspotEdges,
        maximum_work: usize,
        request: &HealthHotspotsRequest,
        ranks: Range<usize>,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<HealthHotspotsPageResult> {
        let (churn, churn_oid, churn_ok) = collect_churn(
            self.config().canonical_root(),
            request.churn_commit_limit,
            &request.churn_path_filter,
            cancellation,
        )?;
        let runtime = collect_runtime_observations(edges, cancellation)?;
        let availability = HotspotLayerAvailability {
            churn: churn_ok,
            runtime: !runtime.is_empty(),
        };
        // Filter only after the complete ranking is scored so normalized
        // layers, IDs, and fingerprints do not depend on the filter.
        let ranked = rank_hotspots(
            nodes,
            edges,
            request.weights,
            &churn,
            &runtime,
            availability,
            MAX_HOTSPOT_SUBJECTS,
            maximum_work,
            |subject_kind, path| request.keeps_subject(subject_kind, path),
            || cancellation.is_cancelled(),
        )
        .map_err(hotspot_error)?;
        let is_cancelled = || cancellation.is_cancelled();
        let ids = ranked.ids(is_cancelled).map_err(hotspot_error)?;
        let collection_digest = collection_digest(
            &CollectionIdentity {
                snapshot_ids: vec![snapshot_id.as_str().to_owned()],
                manifest_digest: None,
                changed_oid: None,
                changed_set_digest: None,
                churn_start_oid: churn_oid,
                churn_commit_limit: Some(request.churn_commit_limit),
                churn_path_filter: request.churn_path_filter.clone(),
                hotspot_weights: Some(request.weights.as_map()),
                hotspot_path_prefixes: request.path_prefixes.clone(),
                hotspot_node_kinds: request.node_kinds.clone(),
                partial_ranges: None,
            },
            &ids,
        );
        let total = ranked.len();
        let offset = ranks.start.min(total);
        let end = ranks.end.clamp(offset, total);
        let findings = ranked
            .findings(&ids, offset..end, is_cancelled)
            .map_err(hotspot_error)?;
        let findings = bound_findings_to(findings, MAX_HOTSPOT_SUBJECTS)?;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        Ok(HealthHotspotsPageResult {
            page: HealthHotspotsResult {
                snapshot_id,
                scan_id,
                collection_digest,
                findings,
            },
            offset,
            total,
            confidence: ranked.confidence,
        })
    }
}

fn hotspot_error(error: HotspotAnalysisError) -> DepgraphServiceError {
    match error {
        HotspotAnalysisError::InvalidInput => DepgraphServiceError::InvalidInput,
        HotspotAnalysisError::Cancelled => DepgraphServiceError::Cancelled,
        HotspotAnalysisError::ResourceExhausted => DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::PreprocessingWorkItems,
            saturating_u64(MAX_HOTSPOT_PREPROCESSING_WORK_ITEMS),
            None,
        ),
        HotspotAnalysisError::SubjectLimit => DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::HealthFindings,
            saturating_u64(MAX_HOTSPOT_SUBJECTS),
            None,
        ),
    }
}

fn compare_health_provenance(
    before: &ScanRecord,
    after: &ScanRecord,
    current_policy_config_digest: &str,
    current_analyzer_version: &str,
    current_finding_contract_version: &str,
    comparability: &mut AuditComparability,
) {
    // Provenance is snapshot evidence, not a value that can be reconstructed
    // from the current repository configuration.  A missing value on either
    // side therefore fails closed just like a changed value.
    comparability.policy_changed = !matches!(
        (
            before.health_policy_config_digest.as_deref(),
            after.health_policy_config_digest.as_deref(),
        ),
        (Some(before), Some(after))
            if before == after && before == current_policy_config_digest
    );
    comparability.contract_changed = !matches!(
        (
            before.health_analyzer_version.as_deref(),
            after.health_analyzer_version.as_deref(),
            before.health_finding_contract_version.as_deref(),
            after.health_finding_contract_version.as_deref(),
        ),
        (Some(before_analyzer), Some(after_analyzer), Some(before_contract), Some(after_contract))
            if before_analyzer == after_analyzer
                && before_contract == after_contract
                && before_analyzer == current_analyzer_version
                && before_contract == current_finding_contract_version
    );
}

fn evaluate_audit_boundary_violations(
    policy: &PolicyConfig,
    before: Option<&PinnedHealthSnapshot>,
    after: &PinnedHealthSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<NewBoundaryViolations> {
    evaluate_audit_boundary_violations_with_limit(
        policy,
        before,
        after,
        cancellation,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
    )
}

fn evaluate_audit_boundary_violations_with_limit(
    policy: &PolicyConfig,
    before: Option<&PinnedHealthSnapshot>,
    after: &PinnedHealthSnapshot,
    cancellation: &CancellationToken,
    maximum_work: usize,
) -> DepgraphServiceResult<NewBoundaryViolations> {
    let boundary_rule_count = policy
        .rules
        .iter()
        .filter(|rule| {
            matches!(
                rule.kind,
                crate::policy::PolicyRuleKind::LayerBoundary
                    | crate::policy::PolicyRuleKind::ForbiddenDependency
                    | crate::policy::PolicyRuleKind::RuntimeBoundary
            )
        })
        .count();
    if boundary_rule_count == 0 {
        return Ok(NewBoundaryViolations::new());
    }
    let Some(before) = before else {
        return Ok(NewBoundaryViolations::new());
    };
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    preflight_policy_work_with_limit(
        Some((before.snapshot(), boundary_rule_count)),
        after.snapshot(),
        boundary_rule_count,
        maximum_work,
        cancellation,
    )?;
    evaluate_new_boundary_violations_cancellable(
        before.id().as_str(),
        before.snapshot(),
        after.id().as_str(),
        after.snapshot(),
        policy,
        maximum_work,
        || cancellation.is_cancelled(),
    )
    .map_err(|source| {
        if is_policy_evaluation_resource_exhausted(&source) {
            DepgraphServiceError::resource_limit(
                DepgraphResourceLimit::PreprocessingWorkItems,
                saturating_u64(maximum_work),
                None,
            )
        } else if is_policy_evaluation_cancelled(&source) || cancellation.is_cancelled() {
            DepgraphServiceError::Cancelled
        } else {
            DepgraphServiceError::PolicyInput
        }
    })
}

struct SnapshotScopedCollection {
    findings: CollectedFindings,
    manifest_digest: Option<String>,
    scan_id: String,
    coverage: CoverageRecord,
    diagnostics: HealthRangeDiagnostics,
}

/// Whole-snapshot collection (layered inputs and the legacy control path).
fn collect_snapshot_scoped(
    snapshot: &GraphSnapshot,
    root: &Path,
    selection: FindingSelection<'_>,
    diagnostics: HealthRangeDiagnostics,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<SnapshotScopedCollection> {
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    let manifests = load_manifests(root, snapshot, cancellation)?;
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    let mut findings = analyze_unused_cancellable(
        snapshot,
        MAX_HEALTH_FINDINGS,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        || cancellation.is_cancelled(),
    )
    .map_err(map_health_analysis_error)?;
    let remaining = MAX_HEALTH_FINDINGS.saturating_sub(findings.len());
    findings.extend(
        analyze_dependencies_cancellable(
            snapshot,
            &manifests,
            remaining,
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            || cancellation.is_cancelled(),
        )
        .map_err(map_health_analysis_error)?,
    );
    let mut collector = FindingCollector::new(selection)?;
    collector.add(findings, cancellation)?;
    Ok(SnapshotScopedCollection {
        findings: collector.finish(&diagnostics, cancellation)?,
        manifest_digest: manifests_digest(&manifests),
        scan_id: snapshot.scan.id.clone(),
        coverage: snapshot.coverage.clone(),
        diagnostics,
    })
}

/// Ranged collection of a plain input inside one store read transaction.
fn collect_ranged(
    store: &Store,
    identity: &HealthInputIdentity,
    root: &Path,
    selection: FindingSelection<'_>,
    options: RangedUnusedOptions<'_>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<SnapshotScopedCollection> {
    let map_ranged_error = |error: RangedHealthError| match error {
        RangedHealthError::Analysis(failure) => map_health_analysis_error(failure.error),
        RangedHealthError::Store(_) if cancellation.is_cancelled() => {
            DepgraphServiceError::Cancelled
        }
        RangedHealthError::Store(source) => source
            .downcast::<DepgraphServiceError>()
            .unwrap_or_else(DepgraphServiceError::store_operation),
    };
    let mut collector = FindingCollector::new(selection)?;
    let limits = options.limits;
    let unused = analyze_unused_ranged_to(
        store,
        identity,
        options,
        || cancellation.is_cancelled(),
        |findings| {
            collector
                .add(findings, cancellation)
                .map_err(anyhow::Error::from)
        },
    )
    .map_err(map_ranged_error)?;
    let mut diagnostics = unused.diagnostics;

    // Dependency findings read the trimmed projection (no diagnostics, and only
    // the evidence that names a manifest) under two more budgets: one for loading, one for matching.
    let projection = load_dependency_projection(store, identity, &limits, &diagnostics, || {
        cancellation.is_cancelled()
    })
    .map_err(map_ranged_error)?;
    diagnostics.work.dependencies_load = projection.work_used;
    let manifests = load_manifests(root, &projection.snapshot, cancellation)?;
    let (dependency_findings, dependency_work) = analyze_dependencies_ranged(
        &projection.snapshot,
        &manifests,
        MAX_HEALTH_FINDINGS,
        &limits,
        || cancellation.is_cancelled(),
    )
    .map_err(map_health_analysis_error)?;
    diagnostics.work.dependencies = dependency_work;
    drop(projection);
    collector.add(dependency_findings, cancellation)?;
    let findings = collector.finish(&diagnostics, cancellation)?;
    diagnostics.peak_rss_kib = crate::health::ranged::peak_rss_kib();
    Ok(SnapshotScopedCollection {
        findings,
        manifest_digest: manifests_digest(&manifests),
        scan_id: unused.scan.id,
        coverage: unused.coverage,
        diagnostics,
    })
}

fn map_health_analysis_error(error: HealthAnalysisError) -> DepgraphServiceError {
    match error {
        HealthAnalysisError::Cancelled => DepgraphServiceError::Cancelled,
        // Every health phase and range is bounded by the shared preprocessing
        // budget, and every response by the finding limit (Issue #581).
        HealthAnalysisError::ResourceExhausted => DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::PreprocessingWorkItems,
            saturating_u64(MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS),
            None,
        ),
        HealthAnalysisError::FindingLimit => DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::HealthFindings,
            saturating_u64(MAX_HEALTH_FINDINGS),
            None,
        ),
        HealthAnalysisError::Integrity => DepgraphServiceError::Integrity,
    }
}

fn manifests_digest(manifests: &[crate::health::ManifestIdentity]) -> Option<String> {
    if manifests.is_empty() {
        return None;
    }
    let payload = serde_json::json!(
        manifests
            .iter()
            .map(|manifest| serde_json::json!({
                "digest": manifest.digest,
                "drifted": manifest.drifted,
                "path": manifest.path,
            }))
            .collect::<Vec<_>>()
    );
    Some(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(
            depgraph_protocol::canonical_json(&payload).as_bytes()
        ))
    ))
}

fn bound_findings(findings: Vec<HealthFinding>) -> DepgraphServiceResult<Vec<HealthFinding>> {
    bound_findings_to(findings, MAX_HEALTH_FINDINGS)
}

fn bound_findings_to(
    mut findings: Vec<HealthFinding>,
    maximum: usize,
) -> DepgraphServiceResult<Vec<HealthFinding>> {
    if findings.len() > maximum {
        return Err(DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::HealthFindings,
            saturating_u64(maximum),
            Some(saturating_u64(findings.len())),
        ));
    }
    for finding in &mut findings {
        if compact_blockers(&mut finding.blockers)? {
            finding.fingerprint = finding_fingerprint(finding);
        }
        for (count, maximum) in [
            (finding.evidence.len(), MAX_HEALTH_EVIDENCE_PER_FINDING),
            (
                finding.remediations.len(),
                MAX_HEALTH_REMEDIATIONS_PER_FINDING,
            ),
            (
                finding.suppressions.len(),
                MAX_HEALTH_SUPPRESSIONS_PER_FINDING,
            ),
        ] {
            if count > maximum {
                return Err(DepgraphServiceError::resource_limit(
                    DepgraphResourceLimit::HealthFindingItems,
                    saturating_u64(maximum),
                    Some(saturating_u64(count)),
                ));
            }
        }
    }
    Ok(findings)
}

fn compact_blockers(blockers: &mut Vec<FindingBlocker>) -> DepgraphServiceResult<bool> {
    if blockers.len() <= MAX_HEALTH_BLOCKERS_PER_FINDING {
        return Ok(false);
    }

    blockers.sort_by(|left, right| {
        left.kind
            .as_str()
            .cmp(right.kind.as_str())
            .then(left.detail.cmp(&right.detail))
    });
    blockers.dedup();
    if blockers.len() <= MAX_HEALTH_BLOCKERS_PER_FINDING {
        return Ok(true);
    }

    let mut by_kind = BTreeMap::<crate::health::BlockerKind, Vec<String>>::new();
    for blocker in blockers.drain(..) {
        by_kind
            .entry(blocker.kind)
            .or_default()
            .push(blocker.detail);
    }
    if by_kind.len() > MAX_HEALTH_BLOCKERS_PER_FINDING {
        return Err(DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::HealthFindingItems,
            saturating_u64(MAX_HEALTH_BLOCKERS_PER_FINDING),
            Some(saturating_u64(by_kind.len())),
        ));
    }

    for (kind, details) in by_kind {
        let detail = if details.len() == 1 {
            details[0].clone()
        } else {
            let digest = hex::encode(Sha256::digest(
                depgraph_protocol::canonical_json(&serde_json::json!(&details)).as_bytes(),
            ));
            format!(
                "{} blockers of kind {}; representative={}; details_sha256=sha256:{digest}",
                details.len(),
                kind.as_str(),
                details.first().map_or("", String::as_str),
            )
        };
        blockers.push(FindingBlocker { kind, detail });
    }
    blockers.sort_by(|left, right| left.kind.as_str().cmp(right.kind.as_str()));
    Ok(true)
}

fn load_manifests(
    root: &Path,
    snapshot: &GraphSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Vec<ManifestIdentity>> {
    let mut paths = crate::health::dependency::manifest_paths_cancellable(
        snapshot,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        || cancellation.is_cancelled(),
    )
    .map_err(map_health_analysis_error)?;
    for default in depgraph_store::DEFAULT_MANIFEST_PATHS {
        if fs::symlink_metadata(root.join(default)).is_ok() {
            paths.insert(default.to_owned());
        }
    }
    if paths.len() > MAX_HEALTH_MANIFESTS {
        return Err(DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::HealthManifests,
            saturating_u64(MAX_HEALTH_MANIFESTS),
            Some(saturating_u64(paths.len())),
        ));
    }
    let mut snapshot_hashes_by_path = BTreeMap::<String, BTreeSet<String>>::new();
    let mut snapshot_hash_work = 0_usize;
    let mut undeclaring_paths = BTreeSet::new();
    for node in &snapshot.nodes {
        health_service_step(
            &mut snapshot_hash_work,
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            cancellation,
        )?;
        let Some(hash) = ["content_hash", "content_digest"]
            .into_iter()
            .find_map(|key| node.properties.get(key).and_then(serde_json::Value::as_str))
        else {
            continue;
        };
        for key in ["path", "manifest_path"] {
            if let Some(path) = node.properties.get(key).and_then(serde_json::Value::as_str) {
                snapshot_hashes_by_path
                    .entry(path.to_owned())
                    .or_default()
                    .insert(hash.to_owned());
            }
        }
        if let Some(path) = python_manifest::scanned_manifest_path(node)
            && !paths.contains(path)
        {
            undeclaring_paths.insert(path);
        }
    }
    let mut manifests = Vec::new();
    let mut total_bytes = 0_usize;
    for path in paths {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let relative =
            RepositoryRelativePath::parse(&path).map_err(|_| DepgraphServiceError::InvalidInput)?;
        match read_confined_manifest(root, relative.as_str(), MAX_HEALTH_MANIFEST_BYTES) {
            Ok((digest, bytes)) => {
                total_bytes = total_bytes
                    .checked_add(bytes.len())
                    .filter(|total| *total <= MAX_HEALTH_TOTAL_MANIFEST_BYTES)
                    .ok_or(DepgraphServiceError::resource_limit(
                        DepgraphResourceLimit::InputBytes,
                        saturating_u64(MAX_HEALTH_TOTAL_MANIFEST_BYTES),
                        None,
                    ))?;
                let declared = parse_declared_dependencies(&path, &bytes);
                let drifted =
                    snapshot_hashes_by_path
                        .get(path.as_str())
                        .is_none_or(|snapshot_hashes| {
                            snapshot_hashes.len() != 1 || !snapshot_hashes.contains(&digest)
                        })
                        || declared.is_none();
                manifests.push(ManifestIdentity {
                    path,
                    digest,
                    declared: declared.unwrap_or_default(),
                    drifted,
                });
            }
            Err(diagnostic)
                if matches!(
                    diagnostic.code,
                    "query_file_unavailable"
                        | "query_file_not_regular"
                        | "query_file_changed_during_open"
                        | "query_file_changed_during_read"
                        | "query_file_metadata_unavailable"
                        | "query_file_read_failed"
                        | "query_file_symlink_rejected"
                        | "query_file_open_failed"
                ) =>
            {
                manifests.push(ManifestIdentity {
                    path,
                    digest: "unavailable".to_owned(),
                    declared: BTreeSet::new(),
                    drifted: true,
                });
            }
            Err(diagnostic)
                if diagnostic.class == QueryFailureClass::Limit
                    || diagnostic.code == "query_file_size_or_type_invalid" =>
            {
                return Err(DepgraphServiceError::ResourceExhausted);
            }
            Err(_) => return Err(DepgraphServiceError::InvalidInput),
        }
    }
    extend_with_first_declarations(
        &mut manifests,
        root,
        &undeclaring_paths,
        &snapshot_hashes_by_path,
        MAX_HEALTH_TOTAL_MANIFEST_BYTES,
        cancellation,
    )?;
    Ok(manifests)
}

/// Add the manifests that had no declaration when they were scanned and have one now.
/// Most of them only configure tools, so neither one that cannot be read nor the limits
/// fail the request.
fn extend_with_first_declarations(
    manifests: &mut Vec<ManifestIdentity>,
    root: &Path,
    undeclaring_paths: &BTreeSet<&str>,
    snapshot_hashes_by_path: &BTreeMap<String, BTreeSet<String>>,
    maximum_total_bytes: usize,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<()> {
    let mut remaining_bytes = maximum_total_bytes;
    for path in undeclaring_paths
        .iter()
        .copied()
        .take(MAX_HEALTH_UNDECLARING_MANIFESTS)
    {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        if remaining_bytes == 0 {
            break;
        }
        let Ok(relative) = RepositoryRelativePath::parse(path) else {
            continue;
        };
        let maximum_bytes = remaining_bytes.min(MAX_HEALTH_MANIFEST_BYTES);
        let Ok((digest, bytes)) = read_confined_manifest(root, relative.as_str(), maximum_bytes)
        else {
            continue;
        };
        remaining_bytes -= bytes.len();
        // The worker found no declaration in these bytes, or rejected them.
        if snapshot_hashes_by_path
            .get(path)
            .is_some_and(|hashes| hashes.contains(&digest))
        {
            continue;
        }
        let declared = parse_declared_dependencies(path, &bytes).unwrap_or_default();
        if !declared.is_empty() {
            manifests.push(ManifestIdentity {
                path: path.to_owned(),
                digest,
                declared,
                drifted: true,
            });
        }
    }
    Ok(())
}

fn health_service_step(
    used: &mut usize,
    maximum: usize,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<()> {
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    if *used >= maximum {
        return Err(DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::PreprocessingWorkItems,
            saturating_u64(maximum),
            None,
        ));
    }
    *used += 1;
    Ok(())
}

fn read_confined_manifest(
    root: &Path,
    relative: &str,
    maximum_bytes: usize,
) -> Result<(String, Vec<u8>), crate::QueryDiagnostic> {
    let bytes = read_bounded_repository_file(root, Path::new(relative), maximum_bytes)?;
    Ok((
        format!("sha256:{}", hex::encode(Sha256::digest(&bytes))),
        bytes,
    ))
}

/// Names in the sections that the language workers record sites for. The other
/// sections have nothing in the graph to compare with: `devDependencies`, and
/// `[workspace.dependencies]`, which only a member that inherits from it declares.
fn parse_declared_dependencies(path: &str, bytes: &[u8]) -> Option<BTreeSet<String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    match Path::new(path).file_name().and_then(|name| name.to_str()) {
        Some("Cargo.toml") => parse_cargo_dependencies(text),
        Some("go.mod") => parse_go_mod(text),
        Some("package.json") => parse_package_json(text),
        _ if python_manifest::is_python_manifest(path) => {
            python_manifest::parse_declared_dependencies(path, text)
        }
        _ if text.trim_start().starts_with('{') => parse_package_json(text),
        _ if text.lines().any(|line| {
            let line = line.trim();
            line.starts_with("module ") || line.starts_with("go ") || line.starts_with("require ")
        }) =>
        {
            parse_go_mod(text)
        }
        _ => parse_cargo_dependencies(text),
    }
}

fn parse_cargo_dependencies(text: &str) -> Option<BTreeSet<String>> {
    let value = toml::from_str::<toml::Value>(text).ok()?;
    let mut names = BTreeSet::new();
    for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
        extend_cargo_dependency_table(&mut names, value.get(table));
    }
    if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
                extend_cargo_dependency_table(&mut names, target.get(table));
            }
        }
    }
    Some(names)
}

fn extend_cargo_dependency_table(names: &mut BTreeSet<String>, value: Option<&toml::Value>) {
    if let Some(dependencies) = value.and_then(toml::Value::as_table) {
        names.extend(dependencies.keys().cloned());
    }
}

fn parse_go_mod(text: &str) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let mut in_require_block = false;
    for raw in text.lines() {
        let line = raw
            .split_once("//")
            .map_or(raw, |(before, _)| before)
            .trim();
        if in_require_block {
            if line == ")" {
                in_require_block = false;
            } else if !line.is_empty() {
                let mut fields = line.split_whitespace();
                let (Some(name), Some(_version)) = (fields.next(), fields.next()) else {
                    return None;
                };
                names.insert(name.to_owned());
            }
            continue;
        }
        let Some(requirement) = line.strip_prefix("require ") else {
            continue;
        };
        let requirement = requirement.trim();
        if requirement == "(" {
            in_require_block = true;
        } else {
            let mut fields = requirement.split_whitespace();
            let (Some(name), Some(_version)) = (fields.next(), fields.next()) else {
                return None;
            };
            names.insert(name.to_owned());
        }
    }
    (!in_require_block).then_some(names)
}

fn parse_package_json(text: &str) -> Option<BTreeSet<String>> {
    let value = serde_json::from_str::<serde_json::Value>(text).ok()?;
    value.as_object()?;
    let mut names = BTreeSet::new();
    for key in ["dependencies", "optionalDependencies", "peerDependencies"] {
        if let Some(section) = value.get(key) {
            let deps = section.as_object()?;
            names.extend(deps.keys().cloned());
        }
    }
    Some(names)
}

fn resolve_before_snapshot(
    after_request: &mut SnapshotReadRequest,
    explicit: Option<&str>,
    target_oid: &str,
    comparability: &mut AuditComparability,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<PinnedHealthSnapshot>> {
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    if let Some(explicit) = explicit {
        let locator = SnapshotLocator::parse(explicit)?;
        let id = match &locator {
            SnapshotLocator::StableId(id) => ResolvedSnapshotId::from_completed(id.clone())?,
            SnapshotLocator::Current => after_request.snapshot_id().clone(),
            SnapshotLocator::Name(name) => {
                let cancellation_check = cancellation.clone();
                let resolved = after_request.store().interruptible_read(
                    move || cancellation_check.is_cancelled(),
                    |store| store.snapshot_id_for_name(name),
                );
                let id = resolved
                    .map_err(DepgraphServiceError::store_operation)?
                    .ok_or(DepgraphServiceError::NotFound)?;
                ResolvedSnapshotId::from_completed(id)?
            }
            SnapshotLocator::Attempt(_) => return Err(DepgraphServiceError::InvalidInput),
        };
        let loaded = load_snapshot_by_id(after_request, id.as_str(), cancellation)?;
        if loaded.scan.source_revision.as_deref() != Some(target_oid) {
            comparability.base_mismatch = true;
        }
        return Ok(Some(PinnedHealthSnapshot {
            id,
            snapshot: loaded,
        }));
    }
    let target_oid = target_oid.to_owned();
    let cancellation_check = cancellation.clone();
    let id = after_request
        .store()
        .interruptible_read(
            move || cancellation_check.is_cancelled(),
            |store| store.first_completed_snapshot_id_for_source_revision(&target_oid),
        )
        .map_err(DepgraphServiceError::store_operation)?;
    let Some(id) = id else {
        return Ok(None);
    };
    let loaded = load_snapshot_by_id(after_request, &id, cancellation)?;
    Ok(Some(PinnedHealthSnapshot {
        id: ResolvedSnapshotId::from_completed(id)?,
        snapshot: loaded,
    }))
}

fn load_snapshot_by_id(
    request: &mut SnapshotReadRequest,
    snapshot_id: &str,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<std::sync::Arc<GraphSnapshot>> {
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    let id = snapshot_id.to_owned();
    let cancellation_check = cancellation.clone();
    request
        .store()
        .interruptible_read(
            move || cancellation_check.is_cancelled(),
            move |store| store.load_completed_snapshot_shared(&id),
        )
        .map_err(DepgraphServiceError::store_operation)
}

fn completeness_rank(levels: &[String]) -> u8 {
    if levels
        .iter()
        .any(|level| level.contains("semantic-complete"))
    {
        2
    } else if levels.iter().any(|level| level.contains("syntax-complete")) {
        1
    } else {
        0
    }
}

fn valid_git_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_GIT_REF_BYTES
        && !value.starts_with('-')
        && !value.chars().any(char::is_control)
}

fn profile_identities(
    snapshot: &GraphSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeSet<(String, String)>> {
    let mut identities = BTreeSet::new();
    let mut work = 0_usize;
    for profile in &snapshot.profiles {
        health_service_step(
            &mut work,
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            cancellation,
        )?;
        identities.insert((profile.id.clone(), profile.language.clone()));
    }
    Ok(identities)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ProfileMatrixIdentity {
    entry_id: String,
    effective_input_id: String,
    language: String,
    profile_ids: Vec<String>,
    parent_profile_ids: Vec<String>,
    phases: Vec<String>,
    selection_reasons: Vec<String>,
}

fn profile_matrix_identities(
    snapshot: &GraphSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeSet<ProfileMatrixIdentity>> {
    let mut identities = BTreeSet::new();
    let mut work = 0_usize;
    for entry in &snapshot.profile_matrix.entries {
        health_service_step(
            &mut work,
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            cancellation,
        )?;
        identities.insert(ProfileMatrixIdentity {
            entry_id: entry.id.clone(),
            effective_input_id: entry.effective_input_id.clone(),
            language: entry.language.clone(),
            profile_ids: entry.profile_ids.clone(),
            parent_profile_ids: entry.parent_profile_ids.clone(),
            phases: entry.phases.clone(),
            selection_reasons: entry.selection_reasons.clone(),
        });
    }
    Ok(identities)
}

fn changed_set_digest(changed_set: &GitChangedSet) -> String {
    let payload = serde_json::json!({
        "changes": changed_set.changes,
        "head": changed_set.head,
        "merge_base": changed_set.merge_base,
        "repository_prefix": changed_set.repository_prefix,
        "resolved_ref": changed_set.resolved_ref,
    });
    format!(
        "changed-set:sha256:{}",
        hex::encode(Sha256::digest(
            depgraph_protocol::canonical_json(&payload).as_bytes()
        ))
    )
}

fn map_git_query_error(
    error: &anyhow::Error,
    cancellation: &CancellationToken,
) -> DepgraphServiceError {
    if cancellation.is_cancelled() {
        DepgraphServiceError::Cancelled
    } else if is_resource_exhausted(error) {
        DepgraphServiceError::ResourceExhausted
    } else {
        DepgraphServiceError::InvalidInput
    }
}

fn collect_churn(
    root: &Path,
    limit: u32,
    path_filter: &[String],
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<(BTreeMap<String, u64>, Option<String>, bool)> {
    match read_git_churn_cancellable(root, limit, path_filter, || cancellation.is_cancelled()) {
        Ok(churn) => Ok((churn.counts_by_path, Some(churn.head), true)),
        Err(_) if cancellation.is_cancelled() => Err(DepgraphServiceError::Cancelled),
        Err(_) => Ok((BTreeMap::new(), None, false)),
    }
}

fn collect_runtime_observations(
    edges: &impl HotspotEdges,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeMap<String, u64>> {
    let mut counts = BTreeMap::<String, u64>::new();
    let mut work = 0_usize;
    for (source, target, is_runtime) in edges.endpoints() {
        health_service_step(
            &mut work,
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            cancellation,
        )?;
        if is_runtime {
            for id in [source, target] {
                *counts.entry(id.to_owned()).or_insert(0) += 1;
            }
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use depgraph_protocol::{EvidenceKind, Precision, ResolutionStatus};
    use depgraph_store::{CoverageRecord, ProfileMatrixRecord, ScanRecord};

    use super::*;
    use crate::health::{BlockerKind, DEFAULT_HOTSPOT_WEIGHTS, FindingIdentity, finish_finding};
    use crate::policy::{
        POLICY_SCHEMA_VERSION, PolicyCondition, PolicyEvidenceRequirement, PolicyMatchKind,
        PolicyProfileFilter, PolicyRule, PolicyRuleKind, PolicySelector, PolicySelectorCardinality,
        PolicySelectorField, PolicySelectorKind, PolicySelectorScope,
    };

    fn bounded_runtime_policy() -> PolicyConfig {
        let selector = |value: &str, cardinality| PolicySelector {
            kind: PolicySelectorKind::Component,
            field: PolicySelectorField::Locator,
            match_kind: PolicyMatchKind::Prefix,
            value: value.to_owned(),
            cardinality,
            exclude: Vec::new(),
            scope: PolicySelectorScope::default(),
        };
        PolicyConfig {
            schema_version: POLICY_SCHEMA_VERSION.to_owned(),
            rules: vec![PolicyRule {
                id: "health-runtime-boundary".to_owned(),
                kind: PolicyRuleKind::RuntimeBoundary,
                severity: crate::policy::PolicySeverity::Error,
                source: selector("component:source-", PolicySelectorCardinality::Many),
                target: selector("component:boundary", PolicySelectorCardinality::One),
                profiles: PolicyProfileFilter::default(),
                condition: PolicyCondition::default(),
                precisions: vec![Precision::Exact],
                resolution_statuses: vec![ResolutionStatus::Resolved],
                evidence: PolicyEvidenceRequirement {
                    kinds: vec![EvidenceKind::Source],
                    minimum_spans: 1,
                    primary_only: true,
                },
                threshold: None,
            }],
            suppressions: Vec::new(),
        }
    }

    fn empty_snapshot() -> GraphSnapshot {
        GraphSnapshot {
            scan: ScanRecord {
                id: "scan:health-limit-test".to_owned(),
                root: "/health-limit-test".to_owned(),
                status: "completed".to_owned(),
                strict: false,
                started_at: String::new(),
                completed_at: None,
                project_code_executed: false,
                error: None,
                parent_snapshot_id: None,
                source_revision: None,
                health_policy_config_digest: None,
                health_analyzer_version: None,
                health_finding_contract_version: None,
            },
            profiles: Vec::new(),
            nodes: Vec::new(),
            sites: Vec::new(),
            edges: Vec::new(),
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        }
    }

    fn pinned_snapshot(digest: char) -> PinnedHealthSnapshot {
        let stable_id = format!("snapshot:sha256:{}", digest.to_string().repeat(64));
        PinnedHealthSnapshot {
            id: ResolvedSnapshotId::from_completed(stable_id).expect("stable test snapshot ID"),
            snapshot: std::sync::Arc::new(empty_snapshot()),
        }
    }

    #[test]
    fn issue_581_health_analysis_errors_name_the_work_budget_and_finding_limit() {
        assert!(matches!(
            map_health_analysis_error(HealthAnalysisError::ResourceExhausted),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::PreprocessingWorkItems,
                maximum,
                observed: None,
            } if maximum == MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS as u64
        ));
        assert!(matches!(
            map_health_analysis_error(HealthAnalysisError::FindingLimit),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::HealthFindings,
                maximum,
                observed: None,
            } if maximum == MAX_HEALTH_FINDINGS as u64
        ));
        assert!(matches!(
            map_health_analysis_error(HealthAnalysisError::Cancelled),
            DepgraphServiceError::Cancelled
        ));
    }

    #[test]
    fn issue_439_health_boundary_maps_policy_budget_and_cancellation() {
        let policy = bounded_runtime_policy();
        let before = pinned_snapshot('a');
        let after = pinned_snapshot('b');
        let live = CancellationToken::new();
        let exhausted =
            evaluate_audit_boundary_violations_with_limit(&policy, Some(&before), &after, &live, 0);
        assert!(matches!(
            exhausted,
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::PreprocessingWorkItems,
                maximum: 0,
                observed: None,
            })
        ));

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            evaluate_audit_boundary_violations_with_limit(
                &policy,
                Some(&before),
                &after,
                &cancelled,
                usize::MAX,
            ),
            Err(DepgraphServiceError::Cancelled)
        ));
    }
    fn finding_with_blockers(blockers: Vec<FindingBlocker>) -> HealthFinding {
        finish_finding(
            FindingIdentity {
                kind: FindingKind::UnusedType,
                subject_id: "type:large-blocker-set".to_owned(),
                profile_scope: None,
                witness_key: serde_json::json!({"path": "src/large.rs"}),
            },
            "type",
            None,
            "unused type",
            blockers,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
            true,
        )
    }

    #[test]
    fn issue_436_health_service_compacts_oversized_blocker_sets_deterministically() {
        let single = finding_with_blockers(vec![FindingBlocker {
            kind: BlockerKind::HeuristicPrecision,
            detail: "edge edge:single is heuristic".to_owned(),
        }]);
        assert_eq!(bound_findings(vec![single.clone()]).unwrap(), [single]);

        let duplicate = FindingBlocker {
            kind: BlockerKind::Unresolved,
            detail: "site site:duplicate is unresolved".to_owned(),
        };
        let deduplicated = bound_findings(vec![finding_with_blockers(vec![
            duplicate.clone();
            MAX_HEALTH_BLOCKERS_PER_FINDING
                + 1
        ])])
        .unwrap()
        .pop()
        .expect("deduplicated finding");
        assert_eq!(deduplicated.blockers, [duplicate]);
        assert_eq!(deduplicated.fingerprint, finding_fingerprint(&deduplicated));

        let details = (0..=MAX_HEALTH_BLOCKERS_PER_FINDING)
            .map(|index| format!("edge edge:heuristic:{index:02} is heuristic"))
            .collect::<Vec<_>>();
        let mut blockers = details
            .iter()
            .map(|detail| FindingBlocker {
                kind: BlockerKind::HeuristicPrecision,
                detail: detail.clone(),
            })
            .collect::<Vec<_>>();
        blockers.push(FindingBlocker {
            kind: BlockerKind::PublicSurface,
            detail: "public API surface".to_owned(),
        });
        let mut reversed = blockers.clone();
        reversed.reverse();

        let first = bound_findings(vec![finding_with_blockers(blockers)])
            .unwrap()
            .pop()
            .expect("compacted finding");
        let second = bound_findings(vec![finding_with_blockers(reversed)])
            .unwrap()
            .pop()
            .expect("compacted finding");
        assert_eq!(first.blockers, second.blockers);
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(first.confidence, Confidence::Indeterminate);
        assert_eq!(first.blockers.len(), 2);
        assert_eq!(first.blockers[0].kind, BlockerKind::HeuristicPrecision);
        assert_eq!(
            first.blockers[0].detail,
            "33 blockers of kind heuristic-precision; representative=edge edge:heuristic:00 is heuristic; details_sha256=sha256:13a9adf5625cfa00c3bf1d78b7f04fb2f877f2abbe1778f43e42a757ca072f50"
        );
        assert_eq!(first.blockers[1].kind, BlockerKind::PublicSurface);
        assert_eq!(first.blockers[1].detail, "public API surface");
        assert_eq!(first.fingerprint, finding_fingerprint(&first));
    }

    #[test]
    fn issue_423_manifest_parsers_cover_declared_sections_only() {
        let go = parse_go_mod(
            r#"
module example.test/app
go 1.26
require example.test/direct v1.0.0
require (
    example.test/block v2.0.0
)
replace (
    example.test/old => example.test/new v1.0.0
)
exclude example.test/excluded v1.2.3
"#,
        )
        .expect("valid go.mod");
        assert_eq!(
            go,
            BTreeSet::from([
                "example.test/block".to_owned(),
                "example.test/direct".to_owned(),
            ])
        );

        let cargo = parse_cargo_dependencies(
            r#"
[workspace]
members = []
[workspace.dependencies]
inheritable = "1"
[dependencies]
serde.workspace = true
[target."cfg(unix)".dependencies]
libc = "1"
"#,
        )
        .expect("valid Cargo.toml");
        assert_eq!(
            cargo,
            BTreeSet::from(["libc".to_owned(), "serde".to_owned()])
        );

        let package =
            parse_package_json(
                r#"{"dependencies":{"prod":"1"},"peerDependencies":{"host":"1"},"devDependencies":{"host":"1","test":"1"}}"#,
            )
            .expect("valid package.json");
        assert_eq!(
            package,
            BTreeSet::from(["host".to_owned(), "prod".to_owned()])
        );

        assert!(parse_cargo_dependencies("[dependencies\nserde = 1").is_none());
        assert!(parse_go_mod("module example.test/app\nrequire (\n x.test/y v1").is_none());
        assert!(parse_package_json(r#"{"dependencies":[]}"#).is_none());
    }

    #[test]
    fn issue_423_hotspot_paths_are_repository_relative_and_canonical() {
        assert!(
            HealthHotspotsRequest::try_new(
                8,
                vec!["../outside".to_owned()],
                DEFAULT_HOTSPOT_WEIGHTS,
            )
            .is_err()
        );
        assert!(
            HealthHotspotsRequest::try_new(
                8,
                vec!["/absolute".to_owned()],
                DEFAULT_HOTSPOT_WEIGHTS,
            )
            .is_err()
        );
        let request = HealthHotspotsRequest::try_new(
            8,
            vec!["src/lib.rs".to_owned(), "src/lib.rs".to_owned()],
            DEFAULT_HOTSPOT_WEIGHTS,
        )
        .expect("valid hotspot request");
        assert_eq!(request.churn_path_filter(), ["src/lib.rs"]);
    }

    fn issue_543_unfiltered_request() -> HealthHotspotsRequest {
        HealthHotspotsRequest::try_new(8, Vec::new(), DEFAULT_HOTSPOT_WEIGHTS)
            .expect("valid hotspot request")
    }

    #[test]
    fn issue_543_hotspot_result_filter_rejects_invalid_path_prefixes() {
        for prefix in [
            "",
            "../outside",
            "/absolute",
            "src/lib/",
            "src//lib",
            "./src",
            "src\\lib",
            "C:/src",
            "src/\u{7}lib",
        ] {
            assert!(
                issue_543_unfiltered_request()
                    .with_result_filter(vec![prefix.to_owned()], Vec::new())
                    .is_err(),
                "{prefix:?} must be rejected"
            );
        }
        assert!(
            issue_543_unfiltered_request()
                .with_result_filter(vec!["a".repeat(513)], Vec::new())
                .is_err()
        );
        assert!(
            issue_543_unfiltered_request()
                .with_result_filter(
                    vec!["src".to_owned(); MAX_HEALTH_FILTER_ITEMS + 1],
                    Vec::new()
                )
                .is_err()
        );
    }

    #[test]
    fn issue_543_hotspot_result_filter_rejects_unknown_node_kinds() {
        for kind in ["", "package", "File", "unused-file", "external"] {
            assert!(
                issue_543_unfiltered_request()
                    .with_result_filter(Vec::new(), vec![kind.to_owned()])
                    .is_err(),
                "{kind:?} must be rejected"
            );
        }
        assert!(
            issue_543_unfiltered_request()
                .with_result_filter(
                    Vec::new(),
                    vec!["file".to_owned(); MAX_HEALTH_FILTER_ITEMS + 1]
                )
                .is_err()
        );
    }

    #[test]
    fn issue_543_hotspot_result_filter_is_sorted_and_deduplicated() {
        let request = issue_543_unfiltered_request()
            .with_result_filter(
                vec!["src/lib".to_owned(), "app".to_owned(), "src/lib".to_owned()],
                vec!["symbol".to_owned(), "file".to_owned(), "symbol".to_owned()],
            )
            .expect("valid result filter");
        assert_eq!(request.path_prefixes(), ["app", "src/lib"]);
        assert_eq!(request.node_kinds(), ["file", "symbol"]);
        let unfiltered = issue_543_unfiltered_request();
        assert!(unfiltered.path_prefixes().is_empty());
        assert!(unfiltered.node_kinds().is_empty());
    }

    #[test]
    fn issue_440_hotspot_request_rejects_invalid_weights() {
        assert!(
            HealthHotspotsRequest::try_new(
                8,
                Vec::new(),
                HotspotWeights {
                    fan_in: 10_001,
                    fan_out: 0,
                    reverse_impact: 0,
                    git_churn: 0,
                    runtime: 0,
                },
            )
            .is_err()
        );
        assert!(
            HealthHotspotsRequest::try_new(
                8,
                Vec::new(),
                HotspotWeights {
                    fan_in: 4_000,
                    fan_out: 4_000,
                    reverse_impact: 4_000,
                    git_churn: 0,
                    runtime: 0,
                },
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn issue_423_manifest_reader_rejects_symlink_components() {
        use std::os::unix::fs::symlink;

        let repository = tempfile::tempdir().expect("repository");
        let outside = tempfile::tempdir().expect("outside");
        fs::write(
            outside.path().join("Cargo.toml"),
            "[dependencies]\nserde = \"1\"\n",
        )
        .expect("outside manifest");
        symlink(outside.path(), repository.path().join("linked")).expect("symlink");
        let error = read_confined_manifest(
            repository.path(),
            "linked/Cargo.toml",
            MAX_HEALTH_MANIFEST_BYTES,
        )
        .expect_err("symlinked manifest must fail closed");
        assert_eq!(error.class, QueryFailureClass::Security);
    }

    #[test]
    fn issue_829_manifests_without_declarations_are_read_within_the_total() {
        let repository = tempfile::tempdir().unwrap();
        let paths = ["a", "b", "c"].map(|name| format!("requirements-{name}.txt"));
        for (path, text) in paths.iter().zip(["first\n", "too-long\n", "x\n"]) {
            fs::write(repository.path().join(path), text).unwrap();
        }
        let compared = |maximum_total_bytes| {
            let mut manifests = Vec::new();
            extend_with_first_declarations(
                &mut manifests,
                repository.path(),
                &paths.iter().map(String::as_str).collect(),
                &BTreeMap::new(),
                maximum_total_bytes,
                &CancellationToken::new(),
            )
            .unwrap();
            manifests
                .into_iter()
                .map(|manifest| manifest.path)
                .collect::<Vec<_>>()
        };
        assert_eq!(compared(17), paths);
        // The second one is larger than what is left for it, and the third one is not.
        assert_eq!(compared(8), [paths[0].clone(), paths[2].clone()]);
        assert_eq!(compared(6), [paths[0].clone()]);
        assert_eq!(compared(0), Vec::<String>::new());
    }
}
