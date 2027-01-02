use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use depgraph_store::{
    EdgeRecord, EvidenceRecord, GraphSnapshot, NodeRecord, PhaseCoverageRecord,
    ProfileCorrelationRecord, ProfileMatrixEntryRecord, ScanRecord, SiteRecord,
};

use crate::{
    AffectedTestsResult, CancellationToken, DeletedImpactResult, TestImpact,
    deleted_impact::{
        changes_of_deleted_paths, compare_snapshots, impact_of_deleted_changes,
        impact_of_deleted_mappings,
    },
    edge_kind_selection::{EdgeKindFilter, StructuralEdgeSelection},
    impact::{
        ChangedSetImpactResult, GitChangedSet, ImpactFilters, ImpactResult, impact_cancellable,
        impact_changed_set_cancellable, impact_of_mappings_cancellable, paths_changed_set,
        read_git_changed_set_cancellable,
    },
    partial_snapshot::{
        FoundUnresolvedPage, cycles_from_part, load_changed_set_graph, load_compared_graphs,
        load_deleted_paths_graph, load_dependency_graph, load_impact_graph, load_path_graph,
        unresolved_from_part, unresolved_page_from_part,
    },
    query::{
        BoundedTraversalResult, CycleLevel, CycleResult, GraphQueryFilter, InteractiveQuerySummary,
        InteractiveQueryWindow, PathStep, QueryPageDiagnostic, TraversalPageItem, TraversalResult,
        UnresolvedResult, WhyResult, evidence_without_unlocated_targets, filter_allows,
        is_cancelled as is_query_cancelled, is_integrity as is_query_integrity,
        is_resource_exhausted as is_query_resource_exhausted,
        materialize_path_steps_bounded_cancellable, preprocessing_work_limit,
        resolve_selector_bounded_cancellable, tag_selector_argument, traversal_page_items,
        traverse_bounded_filtered_cancellable, unresolved_summary,
    },
    select_affected_tests,
    service::{
        DepgraphResourceLimit, DepgraphService, DepgraphServiceError, DepgraphServiceResult,
        RepositoryPathSelector, ResolvedSnapshotId, SnapshotReadRequest,
    },
    service_limits::{
        MAX_CYCLE_NODE_IDS, MAX_DEPENDENCY_PATH_STEPS, MAX_GRAPH_EVIDENCE_ITEMS,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        MAX_UNRESOLVED_CORRELATION_REASONS, MAX_UNRESOLVED_PHASES,
    },
    symbol_rollup::{DependencyRollup, SymbolRollup, SymbolRollupWork, symbol_rollup_cancellable},
};

const MAX_GRAPH_SELECTOR_BYTES: usize = 4_096;
const MAX_GRAPH_FILTER_ITEMS: usize = 1_024;
const MAX_GRAPH_FILTER_VALUE_BYTES: usize = 4_096;
const MAX_GIT_REF_BYTES: usize = 256;
pub const MAX_UNRESOLVED_EVIDENCE_PER_SITE: usize = MAX_GRAPH_EVIDENCE_ITEMS;
pub const MAX_UNRESOLVED_TARGETS_PER_SITE: usize = 256;

type CanonicalAdjacency<'a> = BTreeMap<&'a str, BTreeMap<(&'a str, &'a str), &'a EdgeRecord>>;

#[derive(Clone, Debug)]
pub struct ImpactRequest {
    selector: String,
    changed_since: Option<String>,
    filters: ImpactFilters,
    allow_partial: bool,
}

impl ImpactRequest {
    pub fn try_new(
        selector: impl Into<String>,
        changed_since: Option<String>,
        filters: ImpactFilters,
    ) -> DepgraphServiceResult<Self> {
        let selector = selector.into();
        validate_selector(&selector)?;
        validate_impact_ref_and_filters(changed_since.as_deref(), &filters)?;
        Ok(Self {
            selector,
            changed_since,
            filters,
            allow_partial: false,
        })
    }

    /// ノード数・辺数の上限で打ち切った探索の部分結果を許可する。
    #[must_use]
    pub const fn with_allow_partial(mut self, allow_partial: bool) -> Self {
        self.allow_partial = allow_partial;
        self
    }

    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector
    }

    #[must_use]
    pub fn changed_since(&self) -> Option<&str> {
        self.changed_since.as_deref()
    }

    #[must_use]
    pub const fn filters(&self) -> &ImpactFilters {
        &self.filters
    }
}

#[derive(Clone, Debug)]
pub struct ImpactServiceResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    impact: ImpactResult,
}

impl ImpactServiceResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub const fn impact(&self) -> &ImpactResult {
        &self.impact
    }
}

pub(crate) fn validate_impact_ref_and_filters(
    changed_since: Option<&str>,
    filters: &ImpactFilters,
) -> DepgraphServiceResult<()> {
    if changed_since.is_some_and(|value| {
        value.is_empty()
            || value.len() > MAX_GIT_REF_BYTES
            || value.starts_with('-')
            || value.chars().any(char::is_control)
    }) || filters.max_nodes == 0
        || filters.max_edges == 0
        || filters.max_nodes > crate::MAX_INTERACTIVE_QUERY_TRAVERSAL
        || filters.max_edges > crate::MAX_INTERACTIVE_QUERY_TRAVERSAL
    {
        return Err(DepgraphServiceError::InvalidInput);
    }
    for values in [
        &filters.profiles,
        &filters.conditions,
        &filters.phases,
        &filters.sessions,
        &filters.environments,
        &filters.edge_kinds,
        &filters.exclude_edge_kinds,
    ] {
        validate_string_filter(values)?;
    }
    Ok(())
}

/// Reverse impact of every change since the merge-base with a Git ref, with
/// no selector: all mapped changed nodes are traversal sources at once.
#[derive(Clone, Debug)]
pub struct ChangedSetImpactRequest {
    changed_since: String,
    filters: ImpactFilters,
    allow_partial: bool,
}

impl ChangedSetImpactRequest {
    pub fn try_new(
        changed_since: impl Into<String>,
        filters: ImpactFilters,
    ) -> DepgraphServiceResult<Self> {
        let changed_since = changed_since.into();
        validate_impact_ref_and_filters(Some(&changed_since), &filters)?;
        Ok(Self {
            changed_since,
            filters,
            allow_partial: false,
        })
    }

    /// ノード数・辺数の上限で打ち切った探索の部分結果を許可する。
    #[must_use]
    pub const fn with_allow_partial(mut self, allow_partial: bool) -> Self {
        self.allow_partial = allow_partial;
        self
    }

    #[must_use]
    pub fn changed_since(&self) -> &str {
        &self.changed_since
    }

    #[must_use]
    pub const fn filters(&self) -> &ImpactFilters {
        &self.filters
    }
}

#[derive(Clone, Debug)]
pub struct ChangedSetImpactServiceResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    impact: ChangedSetImpactResult,
}

impl ChangedSetImpactServiceResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub const fn impact(&self) -> &ChangedSetImpactResult {
        &self.impact
    }
}

#[derive(Clone, Debug)]
pub struct CyclesRequest {
    level: CycleLevel,
    max_traversal: usize,
}

impl CyclesRequest {
    pub fn try_new(level: CycleLevel, max_traversal: usize) -> DepgraphServiceResult<Self> {
        validate_traversal_limit(max_traversal)?;
        Ok(Self {
            level,
            max_traversal,
        })
    }

    #[must_use]
    pub const fn level(&self) -> CycleLevel {
        self.level
    }

    #[must_use]
    pub const fn max_traversal(&self) -> usize {
        self.max_traversal
    }
}

#[derive(Clone, Debug)]
pub struct CyclesResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    cycles: Vec<CycleResult>,
    nodes: Vec<NodeRecord>,
}

impl CyclesResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub fn cycles(&self) -> &[CycleResult] {
        &self.cycles
    }

    /// The nodes the cycles name, in ID order, so a caller can show their
    /// paths and names next to the IDs.
    #[must_use]
    pub fn nodes(&self) -> &[NodeRecord] {
        &self.nodes
    }
}

#[derive(Clone, Debug)]
pub struct UnresolvedRequest {
    kinds: Vec<String>,
    max_traversal: usize,
    page_items: Option<usize>,
}

impl UnresolvedRequest {
    /// A listing whose caller returns every matching site at once (CLI
    /// `--all`): `max_traversal` bounds all of them. Use
    /// [`Self::with_page_items`] for a paged listing.
    pub fn try_new(kinds: Vec<String>, max_traversal: usize) -> DepgraphServiceResult<Self> {
        validate_string_filter(&kinds)?;
        validate_traversal_limit(max_traversal)?;
        let mut kinds = kinds;
        kinds.sort();
        kinds.dedup();
        Ok(Self {
            kinds,
            max_traversal,
            page_items: None,
        })
    }

    /// Marks the listing as paged: the caller returns at most `page_items`
    /// sites per page, so `max_traversal` bounds those rather than every
    /// matching site The total still counts
    /// every match.
    pub fn with_page_items(mut self, page_items: usize) -> DepgraphServiceResult<Self> {
        if page_items == 0 {
            return Err(DepgraphServiceError::InvalidInput);
        }
        self.page_items = Some(page_items);
        Ok(self)
    }

    /// Items one page returns, or `None` when every match is returned.
    #[must_use]
    pub const fn page_items(&self) -> Option<usize> {
        self.page_items
    }

    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.kinds
    }

    #[must_use]
    pub const fn max_traversal(&self) -> usize {
        self.max_traversal
    }
}

#[derive(Clone, Debug)]
pub struct UnresolvedServiceResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    items: Vec<UnresolvedResult>,
}

impl UnresolvedServiceResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub fn items(&self) -> &[UnresolvedResult] {
        &self.items
    }
}

/// One page of the unresolved sites, and what counts all of them.
#[derive(Clone, Debug)]
pub struct UnresolvedPageServiceResult {
    snapshot_id: ResolvedSnapshotId,
    page: FoundUnresolvedPage,
}

impl UnresolvedPageServiceResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.page.scan_id
    }

    #[must_use]
    pub fn window(&self) -> InteractiveQueryWindow<'_, UnresolvedResult> {
        InteractiveQueryWindow {
            items: &self.page.items,
            offset: self.page.offset,
            total: self.page.total,
        }
    }

    /// The summary of every site, not only of the page.
    #[must_use]
    pub const fn summary(&self) -> &InteractiveQuerySummary {
        &self.page.summary
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DependencyDirection {
    Outgoing,
    Incoming,
}

impl DependencyDirection {
    #[must_use]
    pub const fn is_incoming(self) -> bool {
        matches!(self, Self::Incoming)
    }
}

#[derive(Clone, Debug)]
pub struct DependenciesRequest {
    selector: String,
    direction: DependencyDirection,
    transitive: bool,
    filter: GraphQueryFilter,
    max_traversal: usize,
    edge_kind_filter: EdgeKindFilter,
    rollup: Option<DependencyRollup>,
}

impl DependenciesRequest {
    pub fn try_new(
        selector: impl Into<String>,
        direction: DependencyDirection,
        transitive: bool,
        filter: GraphQueryFilter,
        max_traversal: usize,
    ) -> DepgraphServiceResult<Self> {
        let selector = selector.into();
        validate_selector(&selector)?;
        validate_filter(&filter)?;
        validate_traversal_limit(max_traversal)?;
        Ok(Self {
            selector,
            direction,
            transitive,
            filter,
            max_traversal,
            edge_kind_filter: EdgeKindFilter::default(),
            rollup: None,
        })
    }

    /// Also roll up the dependencies of the nodes below the selector
    /// (Issue #623). `None` keeps the dependency list unchanged. A rollup
    /// groups the direct edges of the selector file, so it rejects a
    /// transitive traversal.
    pub fn with_rollup(mut self, rollup: Option<DependencyRollup>) -> DepgraphServiceResult<Self> {
        if rollup.is_some() && self.transitive {
            return Err(DepgraphServiceError::InvalidInput);
        }
        self.rollup = rollup;
        Ok(self)
    }

    #[must_use]
    pub const fn rollup(&self) -> Option<DependencyRollup> {
        self.rollup
    }

    /// Choose which edge kinds the traversal follows (Issue #541).
    ///
    /// The selection is applied while the adjacency is built, so items,
    /// nodes, and `traversed_edges` count only the selected edges. An empty
    /// `edge_kinds` allows every kind; `structural_edges` (omitted means
    /// `DEFAULT_STRUCTURAL_EDGE_SELECTION`) then decides whether structural
    /// edges are followed. A non-empty allowlist alone decides the traversal;
    /// only an explicit exclude combined with a structural kind is
    /// contradictory and rejected.
    pub fn with_edge_kind_filter(
        mut self,
        edge_kinds: Vec<String>,
        structural_edges: Option<StructuralEdgeSelection>,
    ) -> DepgraphServiceResult<Self> {
        self.edge_kind_filter = EdgeKindFilter::try_new(edge_kinds, structural_edges)
            .map_err(|_| DepgraphServiceError::InvalidInput)?;
        Ok(self)
    }

    #[must_use]
    pub const fn edge_kind_filter(&self) -> &EdgeKindFilter {
        &self.edge_kind_filter
    }

    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector
    }

    #[must_use]
    pub const fn direction(&self) -> DependencyDirection {
        self.direction
    }

    #[must_use]
    pub const fn transitive(&self) -> bool {
        self.transitive
    }

    #[must_use]
    pub const fn filter(&self) -> &GraphQueryFilter {
        &self.filter
    }

    #[must_use]
    pub const fn max_traversal(&self) -> usize {
        self.max_traversal
    }
}

#[derive(Clone, Debug)]
pub struct DependenciesResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    traversal: TraversalResult,
    items: Vec<TraversalPageItem>,
    complete: bool,
    traversed_edges: u64,
    diagnostics: Vec<QueryPageDiagnostic>,
    analysis_degradations: Vec<AnalysisDegradation>,
    symbol_rollup: Option<SymbolRollup>,
}

impl DependenciesResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub const fn traversal(&self) -> &TraversalResult {
        &self.traversal
    }

    pub fn items(&self) -> &[TraversalPageItem] {
        &self.items
    }

    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }

    #[must_use]
    pub const fn traversed_edges(&self) -> u64 {
        self.traversed_edges
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[QueryPageDiagnostic] {
        &self.diagnostics
    }

    /// Profiles of the snapshot whose analysis fell back to a less precise
    /// mode (Issue #579). Empty when every profile ran at full precision.
    #[must_use]
    pub fn analysis_degradations(&self) -> &[AnalysisDegradation] {
        &self.analysis_degradations
    }

    /// File-level rollup of the selector's symbol dependencies, present only
    /// when the request asked for it (Issue #623).
    #[must_use]
    pub const fn symbol_rollup(&self) -> Option<&SymbolRollup> {
        self.symbol_rollup.as_ref()
    }
}

/// Analysis mode a profile fell back to.
pub const RUST_SYNTAX_ONLY_ANALYSIS_MODE: &str = "syntax-only";

/// Reason recorded when the core reran a Rust unit in syntax-only mode after
/// the worker exceeded its memory limit or ended abnormally. Matches the scan
/// diagnostic code.
pub const RUST_SYNTAX_ONLY_FALLBACK_REASON: &str = "rust-hir-syntax-only-fallback";

/// Maximum degraded profiles reported for one snapshot.
pub const MAX_ANALYSIS_DEGRADATIONS: usize = 256;

/// Maximum reasons reported for one degraded profile.
pub const MAX_ANALYSIS_DEGRADATION_REASONS: usize = 16;

/// One snapshot profile whose analysis was less precise than requested, for
/// example a Rust profile that ran in syntax-only mode because rust-analyzer
/// HIR exceeded the worker memory budget (Issue #579).
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AnalysisDegradation {
    pub profile_id: String,
    pub language: String,
    pub analysis_mode: String,
    pub reasons: Vec<String>,
}

/// The degraded profiles of `snapshot`, sorted by profile ID.
///
/// A Rust profile is degraded when its `rust_hir_mode` property is
/// `syntax-only`. Its reasons are the profile coverage reasons that name the
/// HIR fallback (`rust-hir-*`, such as `rust-hir-memory-budget` from the
/// worker) and, when the core reran the unit after a full-mode failure,
/// [`RUST_SYNTAX_ONLY_FALLBACK_REASON`].
#[must_use]
pub fn snapshot_analysis_degradations(snapshot: &GraphSnapshot) -> Vec<AnalysisDegradation> {
    let mut degradations = snapshot
        .profiles
        .iter()
        .filter(|profile| {
            profile
                .properties
                .get("rust_hir_mode")
                .and_then(serde_json::Value::as_str)
                == Some(RUST_SYNTAX_ONLY_ANALYSIS_MODE)
        })
        .map(|profile| {
            let mut reasons = profile
                .coverage
                .iter()
                .flat_map(|coverage| coverage.reasons.iter())
                .filter(|reason| reason.starts_with("rust-hir-"))
                .cloned()
                .collect::<BTreeSet<_>>();
            if profile
                .properties
                .get("rust_hir_mode_reason")
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                reasons.insert(RUST_SYNTAX_ONLY_FALLBACK_REASON.to_owned());
            }
            AnalysisDegradation {
                profile_id: profile.id.clone(),
                language: profile.language.clone(),
                analysis_mode: RUST_SYNTAX_ONLY_ANALYSIS_MODE.to_owned(),
                reasons: reasons
                    .into_iter()
                    .take(MAX_ANALYSIS_DEGRADATION_REASONS)
                    .collect(),
            }
        })
        .collect::<Vec<_>>();
    degradations.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
    degradations.truncate(MAX_ANALYSIS_DEGRADATIONS);
    degradations
}

#[derive(Clone, Debug)]
pub struct ExplainPathRequest {
    from: String,
    to: String,
    filter: GraphQueryFilter,
    max_traversal: usize,
}

impl ExplainPathRequest {
    pub fn try_new(
        from: impl Into<String>,
        to: impl Into<String>,
        filter: GraphQueryFilter,
        max_traversal: usize,
    ) -> DepgraphServiceResult<Self> {
        let from = from.into();
        let to = to.into();
        validate_selector(&from)?;
        validate_selector(&to)?;
        validate_filter(&filter)?;
        validate_traversal_limit(max_traversal)?;
        Ok(Self {
            from,
            to,
            filter,
            max_traversal,
        })
    }

    #[must_use]
    pub fn from(&self) -> &str {
        &self.from
    }

    #[must_use]
    pub fn to(&self) -> &str {
        &self.to
    }

    #[must_use]
    pub const fn filter(&self) -> &GraphQueryFilter {
        &self.filter
    }

    #[must_use]
    pub const fn max_traversal(&self) -> usize {
        self.max_traversal
    }
}

#[derive(Clone, Debug)]
pub struct ExplainPathResult {
    snapshot_id: ResolvedSnapshotId,
    scan_id: String,
    path: WhyResult,
    items: Vec<TraversalPageItem>,
    traversed_edges: u64,
}

impl ExplainPathResult {
    #[must_use]
    pub const fn snapshot_id(&self) -> &ResolvedSnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    #[must_use]
    pub const fn path(&self) -> &WhyResult {
        &self.path
    }

    #[must_use]
    pub fn items(&self) -> &[TraversalPageItem] {
        &self.items
    }

    #[must_use]
    pub const fn traversed_edges(&self) -> u64 {
        self.traversed_edges
    }
}

impl DepgraphService {
    pub fn dependencies(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &DependenciesRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<DependenciesResult> {
        let snapshot_id = snapshot_request.snapshot_id().clone();
        let snapshot = load_dependency_graph(snapshot_request, request, cancellation)?;
        let scan_id = snapshot.scan.id.clone();
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let execution = traverse_bounded_filtered_cancellable(
            &snapshot,
            request.selector(),
            request.transitive(),
            request.direction().is_incoming(),
            request.filter(),
            request.edge_kind_filter(),
            request.max_traversal(),
            || cancellation.is_cancelled(),
        )
        .map_err(|source| {
            graph_query_service_error(tag_selector_argument(source, "selector"), cancellation)
        })?;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        ensure_dependency_traversal_complete(&execution, request.max_traversal())?;
        let items =
            traversal_page_items(&execution.result).map_err(|_| DepgraphServiceError::Integrity)?;
        let symbol_rollup = request
            .rollup()
            .map(|_| {
                let file_neighbors = execution
                    .result
                    .nodes
                    .iter()
                    .map(|node| node.id.as_str())
                    .collect::<BTreeSet<_>>();
                let mut work = SymbolRollupWork::new(
                    MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
                    MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
                );
                symbol_rollup_cancellable(
                    &snapshot,
                    &execution.result.root,
                    request.direction().is_incoming(),
                    request.filter(),
                    request.edge_kind_filter(),
                    &file_neighbors,
                    &mut work,
                    &mut || cancellation.is_cancelled(),
                )
            })
            .transpose()
            .map_err(|source| graph_query_service_error(source, cancellation))?;
        Ok(DependenciesResult {
            snapshot_id,
            scan_id,
            traversal: execution.result,
            items,
            complete: execution.complete,
            traversed_edges: execution.traversed_edges,
            diagnostics: execution.diagnostics,
            analysis_degradations: snapshot_analysis_degradations(&snapshot),
            symbol_rollup,
        })
    }

    pub fn explain_path(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ExplainPathRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<ExplainPathResult> {
        let snapshot_id = snapshot_request.snapshot_id().clone();
        let snapshot = load_path_graph(snapshot_request, request, cancellation)?;
        let scan_id = snapshot.scan.id.clone();
        let (path, traversed_edges) = explain_path_bounded(&snapshot, request, cancellation)?;
        let items = path_page_items(&snapshot, &path, cancellation)?;
        Ok(ExplainPathResult {
            snapshot_id,
            scan_id,
            path,
            items,
            traversed_edges,
        })
    }

    pub fn impact(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ImpactRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<ImpactServiceResult> {
        let (_, result) = self.selector_impact(snapshot_request, request, false, cancellation)?;
        Ok(result)
    }

    /// The impact and the graph it was found in, which with `with_tests` also
    /// has what selecting tests reads.
    fn selector_impact(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ImpactRequest,
        with_tests: bool,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<(std::sync::Arc<GraphSnapshot>, ImpactServiceResult)> {
        let part = load_impact_graph(snapshot_request, request, with_tests, cancellation)?;
        let (graph, changed_set) = match part {
            Some(part) => (part.into(), None),
            None => {
                if request.changed_since().is_some() && !snapshot_request.is_current() {
                    return Err(DepgraphServiceError::InvalidInput);
                }
                let snapshot = load_pinned_snapshot(snapshot_request, cancellation)?;
                preflight_impact_snapshot(&snapshot, cancellation)?;
                let changed_set = request
                    .changed_since()
                    .map(|git_ref| {
                        self.read_snapshot_changed_set(&snapshot.scan, git_ref, cancellation)
                    })
                    .transpose()?;
                (snapshot, changed_set)
            }
        };
        let impact = impact_on_snapshot(
            &graph,
            request.selector(),
            changed_set.as_ref(),
            request.filters(),
            request.allow_partial,
            cancellation,
        )?;
        let result = ImpactServiceResult {
            snapshot_id: snapshot_request.snapshot_id().clone(),
            scan_id: graph.scan.id.clone(),
            impact,
        };
        Ok((graph, result))
    }

    /// Reverse impact of the whole changed set with one snapshot read and one
    /// multi-source traversal. Like changed-set `impact`, it bypasses the warm
    /// query cache and requires the current or attempt snapshot to match `HEAD`.
    pub fn impact_changed_set(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ChangedSetImpactRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<ChangedSetImpactServiceResult> {
        let (_, result) = self.git_impact(snapshot_request, request, false, cancellation)?;
        Ok(result)
    }

    fn git_impact(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ChangedSetImpactRequest,
        with_tests: bool,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<(std::sync::Arc<GraphSnapshot>, ChangedSetImpactServiceResult)> {
        if !snapshot_request.is_current() && !snapshot_request.snapshot_id().is_attempt() {
            return Err(DepgraphServiceError::InvalidInput);
        }
        changed_set_impact(
            snapshot_request,
            &|scan| self.read_snapshot_changed_set(scan, request.changed_since(), cancellation),
            request.filters(),
            request.allow_partial,
            with_tests,
            cancellation,
        )
    }

    /// 指定スナップショットに対して相対パス集合を照会する。Git や HEAD は参照しない。
    pub fn impact_paths_set(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        paths: impl IntoIterator<Item = impl AsRef<str>>,
        filters: &ImpactFilters,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<ChangedSetImpactServiceResult> {
        self.impact_paths_set_with_options(snapshot_request, paths, filters, false, cancellation)
    }

    /// パス集合の探索でノード数・辺数の上限に達したときの扱いを選択する。
    pub fn impact_paths_set_with_options(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        paths: impl IntoIterator<Item = impl AsRef<str>>,
        filters: &ImpactFilters,
        allow_partial: bool,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<ChangedSetImpactServiceResult> {
        let (_, result) = self.paths_impact(
            snapshot_request,
            paths,
            filters,
            allow_partial,
            false,
            cancellation,
        )?;
        Ok(result)
    }

    fn paths_impact(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        paths: impl IntoIterator<Item = impl AsRef<str>>,
        filters: &ImpactFilters,
        allow_partial: bool,
        with_tests: bool,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<(std::sync::Arc<GraphSnapshot>, ChangedSetImpactServiceResult)> {
        validate_impact_ref_and_filters(None, filters)?;
        let changed_set = paths_changed_set(paths, || cancellation.is_cancelled())?;
        changed_set_impact(
            snapshot_request,
            &|_| Ok(changed_set.clone()),
            filters,
            allow_partial,
            with_tests,
            cancellation,
        )
    }

    /// 基準側で削除パスを探索する。Git 差分には crate::deleted_paths を使う。
    pub fn deleted_code_impact(
        &self,
        base: &mut SnapshotReadRequest,
        paths: impl IntoIterator<Item = impl AsRef<str>>,
        filters: &ImpactFilters,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<DeletedImpactResult> {
        let changes = changes_of_deleted_paths(paths, filters, cancellation);
        if let Ok(changes) = &changes
            && let Some((graph, mappings)) =
                load_deleted_paths_graph(base, changes, filters, cancellation)?
        {
            return impact_of_deleted_mappings(&graph, mappings, filters, cancellation);
        }
        let base = load_pinned_snapshot(base, cancellation)?;
        // An error of the snapshot comes before one of the request.
        impact_of_deleted_changes(&base, &changes?, filters, cancellation)
    }

    /// 固定済みの 2 つのスナップショットから削除対象と依存元の生存を調べる。
    pub fn deleted_code_impact_between(
        &self,
        base: &mut SnapshotReadRequest,
        target: &mut SnapshotReadRequest,
        filters: &ImpactFilters,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<DeletedImpactResult> {
        let (base, after) = match load_compared_graphs(base, target, filters, cancellation)? {
            Some((base, after)) => (base.into(), after.into()),
            None => (
                load_pinned_snapshot(base, cancellation)?,
                load_pinned_snapshot(target, cancellation)?,
            ),
        };
        compare_snapshots(&base, &after, filters, cancellation, || {
            self.deletion_comparison_changes(&base, &after, target, cancellation)
        })
    }

    fn deletion_comparison_changes(
        &self,
        base: &GraphSnapshot,
        target: &GraphSnapshot,
        request: &mut SnapshotReadRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<Option<GitChangedSet>> {
        let root = self.config().canonical_root();
        let Some(before) = base.scan.source_revision.as_deref() else {
            return Ok(None);
        };
        if std::path::Path::new(&base.scan.root) != root
            || std::path::Path::new(&target.scan.root) != root
        {
            return Ok(None);
        }
        // 同じグラフを再利用した場合、保存済みグラフと直近の scan の
        // リビジョンは異なりうる。固定した比較先に対応する scan だけを使う。
        let snapshot_id = request.snapshot_id().as_str().to_owned();
        let store = request.store();
        let mut after = target.scan.source_revision.clone();
        if let Some(id) = store
            .latest_successful_id()
            .map_err(DepgraphServiceError::store_operation)?
            && store
                .snapshot_id_for_source("scan", &id)
                .map_err(DepgraphServiceError::store_operation)?
                .as_deref()
                == Some(&snapshot_id)
            && let Some(scan) = store
                .scan(&id)
                .map_err(DepgraphServiceError::store_operation)?
        {
            after = scan.source_revision;
        }
        if after.as_deref() == Some(before) {
            // 未コミットの差分は照会時点の作業ツリーを表し、scan した内容とは限らない。
            return Ok(None);
        }
        check_impact_cancellation(cancellation)?;
        let changes =
            read_git_changed_set_cancellable(root, before, || cancellation.is_cancelled());
        check_impact_cancellation(cancellation)?;
        // Git 履歴を参照できないときは、スナップショット内の証拠だけで判定する。
        Ok(changes.ok().filter(|changes| {
            changes.merge_base == before && Some(&changes.head) == after.as_ref()
        }))
    }

    pub fn affected_tests(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ImpactRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<AffectedTestsResult> {
        let (graph, result) =
            self.selector_impact(snapshot_request, request, true, cancellation)?;
        select_affected_tests(&graph, TestImpact::Selector(&result.impact), cancellation)
    }

    pub fn affected_tests_changed_set(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &ChangedSetImpactRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<AffectedTestsResult> {
        let (graph, result) = self.git_impact(snapshot_request, request, true, cancellation)?;
        select_affected_tests(
            &graph,
            TestImpact::ChangedSet(result.impact()),
            cancellation,
        )
    }

    pub fn affected_tests_paths_set(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        paths: impl IntoIterator<Item = impl AsRef<str>>,
        filters: &ImpactFilters,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<AffectedTestsResult> {
        let (graph, result) =
            self.paths_impact(snapshot_request, paths, filters, false, true, cancellation)?;
        select_affected_tests(
            &graph,
            TestImpact::ChangedSet(result.impact()),
            cancellation,
        )
    }

    fn read_snapshot_changed_set(
        &self,
        scan: &ScanRecord,
        git_ref: &str,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<GitChangedSet> {
        let changed_set =
            read_git_changed_set_cancellable(self.config().canonical_root(), git_ref, || {
                cancellation.is_cancelled()
            })
            .map_err(|source| impact_changed_set_service_error(source, cancellation))?;
        if scan.source_revision.as_deref() != Some(changed_set.head.as_str()) {
            return Err(DepgraphServiceError::SnapshotWorktreeMismatch);
        }
        Ok(changed_set)
    }

    pub fn cycles(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &CyclesRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<CyclesResult> {
        let snapshot_id = snapshot_request.snapshot_id().clone();
        if let Some(found) = cycles_from_part(snapshot_request, request, cancellation)? {
            return Ok(CyclesResult {
                snapshot_id,
                scan_id: found.scan_id,
                cycles: found.cycles,
                nodes: found.nodes,
            });
        }
        let snapshot = load_pinned_snapshot(snapshot_request, cancellation)?;
        let cycles = cycles_bounded_cancellable(&snapshot, request, cancellation)?;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        let named = cycles
            .iter()
            .flat_map(|cycle| cycle.node_ids.iter().map(String::as_str))
            .collect::<BTreeSet<_>>();
        let mut nodes = snapshot
            .nodes
            .iter()
            .filter(|node| named.contains(node.id.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        nodes.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(CyclesResult {
            snapshot_id,
            scan_id: snapshot.scan.id.clone(),
            cycles,
            nodes,
        })
    }

    pub fn unresolved(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &UnresolvedRequest,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<UnresolvedServiceResult> {
        let snapshot_id = snapshot_request.snapshot_id().clone();
        if let Some((scan_id, items)) =
            unresolved_from_part(snapshot_request, request, cancellation)?
        {
            return Ok(UnresolvedServiceResult {
                snapshot_id,
                scan_id,
                items,
            });
        }
        let snapshot = load_pinned_snapshot(snapshot_request, cancellation)?;
        let items = unresolved_bounded_cancellable(&snapshot, request, cancellation)?;
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        Ok(UnresolvedServiceResult {
            snapshot_id,
            scan_id: snapshot.scan.id.clone(),
            items,
        })
    }

    /// The page of [`Self::unresolved`] after the first `offset` sites. It has
    /// [`UnresolvedRequest::page_items`] sites.
    pub fn unresolved_page(
        &self,
        snapshot_request: &mut SnapshotReadRequest,
        request: &UnresolvedRequest,
        offset: usize,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<UnresolvedPageServiceResult> {
        let found = unresolved_page_from_part(snapshot_request, request, offset, cancellation)?;
        let page = match found {
            Some(page) => page,
            None => {
                let whole = self.unresolved(snapshot_request, request, cancellation)?;
                let total = whole.items.len();
                let offset = offset.min(total);
                let page_items = request.page_items().unwrap_or(usize::MAX);
                let summary = unresolved_summary(&whole.items);
                let items = whole.items.into_iter().skip(offset).take(page_items);
                FoundUnresolvedPage {
                    scan_id: whole.scan_id,
                    offset,
                    total,
                    items: items.collect(),
                    summary,
                }
            }
        };
        Ok(UnresolvedPageServiceResult {
            snapshot_id: snapshot_request.snapshot_id().clone(),
            page,
        })
    }
}

/// Impact of one selector on a snapshot that passed
/// [`preflight_impact_snapshot`], with the service errors of `impact`.
fn impact_on_snapshot(
    snapshot: &GraphSnapshot,
    selector: &str,
    changed_set: Option<&GitChangedSet>,
    filters: &ImpactFilters,
    allow_partial: bool,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<ImpactResult> {
    let result = impact_cancellable(snapshot, selector, changed_set, filters.clone(), || {
        cancellation.is_cancelled()
    })
    .map_err(|source| {
        impact_service_error(tag_selector_argument(source, "selector"), cancellation)
    })?;
    check_impact_cancellation(cancellation)?;
    if !result.complete {
        check_incomplete_impact(&result.diagnostics, filters, allow_partial)?;
    }
    Ok(result)
}

/// The impact of the changed set that `read_changes` finds for the scan, and
/// the graph it was found in, which with `with_tests` also has what selecting
/// tests reads.
pub(crate) fn changed_set_impact(
    request: &mut SnapshotReadRequest,
    read_changes: &dyn Fn(&ScanRecord) -> DepgraphServiceResult<GitChangedSet>,
    filters: &ImpactFilters,
    allow_partial: bool,
    with_tests: bool,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<(std::sync::Arc<GraphSnapshot>, ChangedSetImpactServiceResult)> {
    let part = load_changed_set_graph(request, read_changes, filters, with_tests, cancellation)?;
    let (graph, impact) = if let Some(part) = part {
        let impact = impact_of_mappings_cancellable(
            &part.graph,
            &part.changed_set,
            part.mappings,
            filters.clone(),
            || cancellation.is_cancelled(),
        );
        let impact = checked_changed_set_impact(impact, filters, allow_partial, cancellation)?;
        (part.graph.into(), impact)
    } else {
        let snapshot = load_pinned_snapshot(request, cancellation)?;
        preflight_impact_snapshot(&snapshot, cancellation)?;
        let changed_set = read_changes(&snapshot.scan)?;
        let impact = changed_set_impact_on_snapshot(
            &snapshot,
            &changed_set,
            filters,
            allow_partial,
            cancellation,
        )?;
        (snapshot, impact)
    };
    let result = ChangedSetImpactServiceResult {
        snapshot_id: request.snapshot_id().clone(),
        scan_id: graph.scan.id.clone(),
        impact,
    };
    Ok((graph, result))
}

/// Impact of a whole changed set on a snapshot that passed
/// [`preflight_impact_snapshot`], with the service errors of
/// `impact_changed_set`.
fn changed_set_impact_on_snapshot(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    filters: &ImpactFilters,
    allow_partial: bool,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<ChangedSetImpactResult> {
    let impact = impact_changed_set_cancellable(snapshot, changed_set, filters.clone(), || {
        cancellation.is_cancelled()
    });
    checked_changed_set_impact(impact, filters, allow_partial, cancellation)
}

fn checked_changed_set_impact(
    impact: anyhow::Result<ChangedSetImpactResult>,
    filters: &ImpactFilters,
    allow_partial: bool,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<ChangedSetImpactResult> {
    let result = impact.map_err(|source| impact_service_error(source, cancellation))?;
    check_impact_cancellation(cancellation)?;
    if !result.complete {
        check_incomplete_impact(&result.diagnostics, filters, allow_partial)?;
    }
    Ok(result)
}

/// An impact traversal that stopped at its `max_nodes` / `max_edges` result
/// bound names that bound and the argument that widens it (Issue #581).
fn check_incomplete_impact(
    diagnostics: &[crate::impact::ImpactDiagnostic],
    filters: &ImpactFilters,
    allow_partial: bool,
) -> DepgraphServiceResult<()> {
    let hit = |code: &str| diagnostics.iter().any(|diagnostic| diagnostic.code == code);
    let (limit, maximum) = if hit("impact_node_limit_reached") {
        (DepgraphResourceLimit::ImpactNodes, filters.max_nodes)
    } else if hit("impact_edge_limit_reached") {
        (DepgraphResourceLimit::ImpactEdges, filters.max_edges)
    } else {
        return Err(DepgraphServiceError::ResourceExhausted);
    };
    if allow_partial {
        Ok(())
    } else {
        Err(DepgraphServiceError::resource_limit(
            limit,
            saturating_u64(maximum),
            None,
        ))
    }
}

pub(crate) fn impact_service_error(
    source: anyhow::Error,
    cancellation: &CancellationToken,
) -> DepgraphServiceError {
    if cancellation.is_cancelled() {
        DepgraphServiceError::Cancelled
    } else if let Some((limit, maximum)) = crate::impact::resource_limit(&source) {
        DepgraphServiceError::resource_limit(limit, maximum, None)
    } else if crate::impact::is_resource_exhausted(&source) {
        DepgraphServiceError::ResourceExhausted
    } else if crate::impact::is_integrity(&source) {
        DepgraphServiceError::Integrity
    } else {
        DepgraphServiceError::graph_query(source)
    }
}

fn impact_changed_set_service_error(
    source: anyhow::Error,
    cancellation: &CancellationToken,
) -> DepgraphServiceError {
    if cancellation.is_cancelled() {
        DepgraphServiceError::Cancelled
    } else if let Some((limit, maximum)) = crate::impact::resource_limit(&source) {
        DepgraphServiceError::resource_limit(limit, maximum, None)
    } else if crate::impact::is_resource_exhausted(&source) {
        DepgraphServiceError::ResourceExhausted
    } else {
        DepgraphServiceError::graph_query(source)
    }
}

/// An out-of-range `max_traversal` names the argument and its accepted range
/// (Issue #617).
fn validate_traversal_limit(limit: usize) -> DepgraphServiceResult<()> {
    if !(1..=crate::MAX_INTERACTIVE_QUERY_TRAVERSAL).contains(&limit) {
        return Err(DepgraphServiceError::ArgumentOutOfRange {
            argument: "max_traversal",
            minimum: 1,
            maximum: saturating_u64(crate::MAX_INTERACTIVE_QUERY_TRAVERSAL),
        });
    }
    Ok(())
}

fn graph_query_service_error(
    source: anyhow::Error,
    cancellation: &CancellationToken,
) -> DepgraphServiceError {
    if cancellation.is_cancelled() || is_query_cancelled(&source) {
        DepgraphServiceError::Cancelled
    } else if let Some(maximum) = preprocessing_work_limit(&source) {
        DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::PreprocessingWorkItems,
            saturating_u64(maximum),
            None,
        )
    } else if is_query_resource_exhausted(&source) {
        DepgraphServiceError::ResourceExhausted
    } else if is_query_integrity(&source) {
        DepgraphServiceError::Integrity
    } else {
        DepgraphServiceError::graph_query(source)
    }
}

fn saturating_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// A traversal that stopped early names the bound it hit: its own
/// `max_traversal` edge visits, or otherwise the fixed adjacency inspection
/// ceiling that no request argument widens.
fn ensure_dependency_traversal_complete(
    execution: &BoundedTraversalResult,
    max_traversal: usize,
) -> DepgraphServiceResult<()> {
    if execution.complete {
        return Ok(());
    }
    let max_traversal = saturating_u64(max_traversal);
    Err(if execution.traversed_edges >= max_traversal {
        DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::MaxTraversal,
            max_traversal,
            Some(execution.traversed_edges),
        )
    } else {
        DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::AdjacencyEdgeInspection,
            saturating_u64(crate::MAX_INTERACTIVE_QUERY_TRAVERSAL),
            None,
        )
    })
}

fn validate_string_filter(values: &[String]) -> DepgraphServiceResult<()> {
    if values.len() > MAX_GRAPH_FILTER_ITEMS
        || values.iter().any(|value| {
            value.is_empty()
                || value.len() > MAX_GRAPH_FILTER_VALUE_BYTES
                || value.chars().any(char::is_control)
        })
    {
        return Err(DepgraphServiceError::InvalidInput);
    }
    Ok(())
}

pub(crate) fn check_impact_cancellation(token: &CancellationToken) -> DepgraphServiceResult<()> {
    if token.is_cancelled() {
        Err(DepgraphServiceError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn preflight_impact_snapshot(
    snapshot: &GraphSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<()> {
    preflight_impact_snapshot_with_budget(snapshot, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS, &mut || {
        cancellation.is_cancelled()
    })
}

/// Bounds the snapshot-wide walks of impact that have no budget of their own
/// (the node and edge maps and the changed-path index visit every node, site,
/// edge, and evidence record) and checks the evidence of each edge and site.
///
/// The visits grow with the snapshot, not with the request, so they count
/// together against `scan_maximum`, the fixed snapshot scan ceiling of cycle
/// and unresolved listing and of the path-step scans (Issue #620). Comparing
/// each record count with the request work budget (1,000,000) made `impact`
/// fail on any selector of a Rust HIR snapshot of depgraph-cli itself, whose
/// 1,020,958 evidence records exceeded it alone.
fn preflight_impact_snapshot_with_budget(
    snapshot: &GraphSnapshot,
    scan_maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<()> {
    let mut work = 0;
    for _ in snapshot
        .nodes
        .iter()
        .map(|_| ())
        .chain(snapshot.sites.iter().map(|_| ()))
        .chain(snapshot.edges.iter().map(|_| ()))
    {
        phase_step(&mut work, scan_maximum, is_cancelled)?;
    }
    let mut evidence_per_owner = BTreeMap::<(&str, &str), usize>::new();
    for evidence in &snapshot.evidence {
        phase_step(&mut work, scan_maximum, is_cancelled)?;
        if matches!(evidence.owner_type.as_str(), "edge" | "site") {
            let count = evidence_per_owner
                .entry((evidence.owner_type.as_str(), evidence.owner_id.as_str()))
                .or_default();
            *count += 1;
            if *count > MAX_UNRESOLVED_EVIDENCE_PER_SITE {
                return Err(DepgraphServiceError::ResourceExhausted);
            }
        }
    }
    Ok(())
}

/// The fixed snapshot scan ceiling of cycle and unresolved listing, or of the
/// impact preflight, was hit. No request argument widens it (Issues #617 /
/// #618 / #620).
fn snapshot_scan_limit(maximum: usize) -> DepgraphServiceError {
    DepgraphServiceError::resource_limit(
        DepgraphResourceLimit::PreprocessingWorkItems,
        saturating_u64(maximum),
        None,
    )
}

fn phase_step(
    steps: &mut usize,
    maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<()> {
    if is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    if *steps >= maximum {
        return Err(snapshot_scan_limit(maximum));
    }
    *steps += 1;
    Ok(())
}

fn cycles_bounded_cancellable(
    snapshot: &GraphSnapshot,
    request: &CyclesRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Vec<CycleResult>> {
    cycles_bounded_with_cancellation(snapshot, request, &mut || cancellation.is_cancelled())
}

pub(crate) fn cycles_bounded_with_cancellation(
    snapshot: &GraphSnapshot,
    request: &CyclesRequest,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<Vec<CycleResult>> {
    cycles_bounded_with_budget(
        snapshot,
        request,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        is_cancelled,
    )
}

/// Lists the cycles of one level. Indexing the snapshot and every step of the
/// search count against `scan_maximum`. The strongly connected component
/// search visits each adjacency edge of the level a bounded number of times
/// whatever the result is, so only the edges visited to build the returned
/// representative cycles count toward the request's `max_traversal`
/// (Issue #618). A `max_traversal` smaller than those visits fails after the
/// search with the number of visits as `observed`.
fn cycles_bounded_with_budget(
    snapshot: &GraphSnapshot,
    request: &CyclesRequest,
    scan_maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<Vec<CycleResult>> {
    cycles_of_topology(
        snapshot
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.kind.as_str())),
        snapshot
            .edges
            .iter()
            .map(|edge| (edge.source.as_str(), edge.target.as_str())),
        request,
        scan_maximum,
        is_cancelled,
    )
}

/// [`cycles_bounded_with_budget`] of the graph with these node IDs and kinds
/// and these edge sources and targets.
pub(crate) fn cycles_of_topology<'a>(
    nodes: impl Iterator<Item = (&'a str, &'a str)>,
    edges: impl Iterator<Item = (&'a str, &'a str)>,
    request: &CyclesRequest,
    scan_maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<Vec<CycleResult>> {
    let mut work = CycleWork::new(scan_maximum, request.max_traversal(), is_cancelled);
    let target_kind = request.level().node_kind();
    let mut id_list = Vec::<&str>::new();
    for (id, kind) in nodes {
        work.scan(CycleWorkPhase::Preprocessing)?;
        if kind == target_kind {
            id_list.push(id);
        }
    }
    id_list.sort_unstable();
    id_list.dedup();
    let vertex_count = id_list.len();
    let mut id_to_index = HashMap::<&str, u32>::with_capacity(vertex_count);
    for (index, &id) in id_list.iter().enumerate() {
        id_to_index.insert(
            id,
            u32::try_from(index).map_err(|_| DepgraphServiceError::ResourceExhausted)?,
        );
    }

    let mut adjacency = vec![Vec::<u32>::new(); vertex_count];
    let mut reverse = vec![Vec::<u32>::new(); vertex_count];
    for (source, target) in edges {
        work.scan(CycleWorkPhase::Preprocessing)?;
        if let (Some(&src), Some(&dst)) = (id_to_index.get(source), id_to_index.get(target)) {
            work.scan(CycleWorkPhase::Preprocessing)?;
            adjacency[src as usize].push(dst);
            #[cfg(test)]
            CYCLE_ADJACENCY_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            work.scan(CycleWorkPhase::Preprocessing)?;
            reverse[dst as usize].push(src);
            #[cfg(test)]
            CYCLE_ADJACENCY_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    for targets in &mut adjacency {
        targets.sort_unstable();
        targets.dedup();
    }
    for sources in &mut reverse {
        sources.sort_unstable();
        sources.dedup();
    }

    let mut seen = vec![false; vertex_count];
    let mut finish = Vec::with_capacity(vertex_count);
    let mut stack = Vec::<(u32, usize)>::new();
    for start in 0..vertex_count as u32 {
        work.scan(CycleWorkPhase::Traversal)?;
        if seen[start as usize] {
            continue;
        }
        seen[start as usize] = true;
        stack.clear();
        stack.push((start, 0));
        while let Some((node, cursor)) = stack.last_mut() {
            let targets = &adjacency[*node as usize];
            if *cursor < targets.len() {
                let next = targets[*cursor];
                *cursor += 1;
                work.edge(CycleWorkPhase::Traversal)?;
                if !seen[next as usize] {
                    seen[next as usize] = true;
                    stack.push((next, 0));
                }
            } else {
                work.scan(CycleWorkPhase::Traversal)?;
                let (node, _) = stack.pop().ok_or(DepgraphServiceError::Integrity)?;
                finish.push(node);
            }
        }
    }

    let mut assigned = vec![false; vertex_count];
    let mut components = Vec::<Vec<u32>>::new();
    let mut rev_stack = Vec::<u32>::new();
    while let Some(start) = finish.pop() {
        work.scan(CycleWorkPhase::Traversal)?;
        if assigned[start as usize] {
            continue;
        }
        assigned[start as usize] = true;
        let mut component = Vec::new();
        rev_stack.clear();
        rev_stack.push(start);
        while let Some(node) = rev_stack.pop() {
            work.scan(CycleWorkPhase::Traversal)?;
            component.push(node);
            #[cfg(test)]
            CYCLE_COMPONENT_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for &next in reverse[node as usize].iter().rev() {
                work.edge(CycleWorkPhase::Traversal)?;
                if !assigned[next as usize] {
                    assigned[next as usize] = true;
                    rev_stack.push(next);
                }
            }
        }
        components.push(component);
    }

    let mut in_component = vec![0_u32; vertex_count];
    let mut predecessor = vec![0_u32; vertex_count];
    let mut pred_stamp = vec![0_u32; vertex_count];
    let mut queue = VecDeque::<u32>::new();
    let mut stamp = 0_u32;
    let mut ordered_results = BTreeSet::<Vec<u32>>::new();
    for component in components {
        work.scan(CycleWorkPhase::Finalization)?;
        let &start = component
            .iter()
            .min()
            .ok_or(DepgraphServiceError::Integrity)?;
        let self_loop =
            component.len() == 1 && adjacency[start as usize].binary_search(&start).is_ok();
        if component.len() < 2 && !self_loop {
            continue;
        }
        stamp += 1;
        for &node in &component {
            in_component[node as usize] = stamp;
        }
        let node_ids = representative_cycle_bounded(
            start,
            stamp,
            &in_component,
            &adjacency,
            &mut queue,
            &mut predecessor,
            &mut pred_stamp,
            &mut work,
        )?
        .ok_or(DepgraphServiceError::Integrity)?;
        if node_ids.len() > MAX_CYCLE_NODE_IDS {
            return Err(DepgraphServiceError::ResourceExhausted);
        }
        work.scan(CycleWorkPhase::Finalization)?;
        ordered_results.insert(node_ids);
    }
    work.finish()?;
    let mut results = Vec::with_capacity(ordered_results.len());
    for node_ids in ordered_results {
        work.scan(CycleWorkPhase::Finalization)?;
        results.push(CycleResult {
            level: target_kind.to_owned(),
            node_ids: node_ids
                .into_iter()
                .map(|index| id_list[index as usize].to_owned())
                .collect(),
        });
        #[cfg(test)]
        CYCLE_RESULT_MATERIALIZATION_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
fn representative_cycle_bounded(
    start: u32,
    stamp: u32,
    in_component: &[u32],
    adjacency: &[Vec<u32>],
    queue: &mut VecDeque<u32>,
    predecessor: &mut [u32],
    pred_stamp: &mut [u32],
    work: &mut CycleWork<'_>,
) -> DepgraphServiceResult<Option<Vec<u32>>> {
    queue.clear();
    for &next in &adjacency[start as usize] {
        work.edge(CycleWorkPhase::Finalization)?;
        if in_component[next as usize] != stamp {
            continue;
        }
        if next == start {
            let mut cycle = Vec::with_capacity(2);
            for _ in 0..2 {
                work.scan(CycleWorkPhase::Finalization)?;
                cycle.push(start);
            }
            return Ok(Some(cycle));
        }
        predecessor[next as usize] = start;
        pred_stamp[next as usize] = stamp;
        queue.push_back(next);
    }
    while let Some(node) = queue.pop_front() {
        work.scan(CycleWorkPhase::Finalization)?;
        for &next in &adjacency[node as usize] {
            work.edge(CycleWorkPhase::Finalization)?;
            if in_component[next as usize] != stamp {
                continue;
            }
            if next == start {
                let mut path = vec![node];
                let mut current = node;
                while current != start {
                    work.scan(CycleWorkPhase::Finalization)?;
                    if path.len() >= MAX_CYCLE_NODE_IDS - 1 {
                        return Err(DepgraphServiceError::ResourceExhausted);
                    }
                    if pred_stamp[current as usize] != stamp {
                        return Err(DepgraphServiceError::Integrity);
                    }
                    current = predecessor[current as usize];
                    path.push(current);
                }
                path.reverse();
                if path.len() >= MAX_CYCLE_NODE_IDS {
                    return Err(DepgraphServiceError::ResourceExhausted);
                }
                work.scan(CycleWorkPhase::Finalization)?;
                path.push(start);
                return Ok(Some(path));
            }
            if pred_stamp[next as usize] != stamp {
                predecessor[next as usize] = node;
                pred_stamp[next as usize] = stamp;
                queue.push_back(next);
            }
        }
    }
    Ok(None)
}

#[derive(Clone, Copy)]
enum CycleWorkPhase {
    Preprocessing,
    Traversal,
    Finalization,
}

/// The two work counters of one cycle search.
struct CycleWork<'a> {
    scanned: usize,
    scan_maximum: usize,
    edge_visits: usize,
    max_traversal: usize,
    is_cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> CycleWork<'a> {
    fn new(
        scan_maximum: usize,
        max_traversal: usize,
        is_cancelled: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        Self {
            scanned: 0,
            scan_maximum,
            edge_visits: 0,
            max_traversal,
            is_cancelled,
        }
    }

    /// One snapshot record or one node of the search.
    fn scan(&mut self, phase: CycleWorkPhase) -> DepgraphServiceResult<()> {
        if (self.is_cancelled)() {
            return Err(DepgraphServiceError::Cancelled);
        }
        if self.scanned >= self.scan_maximum {
            return Err(snapshot_scan_limit(self.scan_maximum));
        }
        self.scanned += 1;
        record_cycle_work(phase);
        Ok(())
    }

    /// One adjacency edge the search visits.
    ///
    /// The component search visits every edge of the level once in each
    /// direction whatever the result is, so its visits count against the
    /// snapshot-wide budget only. The visits that build the representative
    /// cycle of each strongly connected component grow with the components
    /// that are returned, so they also count toward `max_traversal`. They do
    /// not stop at it: the snapshot-wide budget still bounds them, and
    /// [`Self::finish`] reports how many the request needed.
    fn edge(&mut self, phase: CycleWorkPhase) -> DepgraphServiceResult<()> {
        if (self.is_cancelled)() {
            return Err(DepgraphServiceError::Cancelled);
        }
        if self.scanned >= self.scan_maximum {
            return Err(snapshot_scan_limit(self.scan_maximum));
        }
        self.scanned += 1;
        if matches!(phase, CycleWorkPhase::Finalization) {
            self.edge_visits = self.edge_visits.saturating_add(1);
            #[cfg(test)]
            CYCLE_EDGE_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        record_cycle_work(phase);
        Ok(())
    }

    /// Fails with the `max_traversal` the request needed when the
    /// representative cycles visited more edges than it allows.
    fn finish(&self) -> DepgraphServiceResult<()> {
        if self.edge_visits > self.max_traversal {
            return Err(DepgraphServiceError::resource_limit(
                DepgraphResourceLimit::MaxTraversal,
                saturating_u64(self.max_traversal),
                Some(saturating_u64(self.edge_visits)),
            ));
        }
        Ok(())
    }
}

fn record_cycle_work(phase: CycleWorkPhase) {
    #[cfg(test)]
    match phase {
        CycleWorkPhase::Preprocessing => {
            CYCLE_PREPROCESSING_WORK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        CycleWorkPhase::Traversal => {
            CYCLE_TRAVERSAL_WORK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        CycleWorkPhase::Finalization => {
            CYCLE_FINALIZATION_WORK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    #[cfg(not(test))]
    let _ = phase;
}

#[cfg(test)]
static CYCLE_PREPROCESSING_WORK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CYCLE_TRAVERSAL_WORK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CYCLE_FINALIZATION_WORK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CYCLE_EDGE_VISITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CYCLE_ADJACENCY_INSERT_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CYCLE_COMPONENT_INSERT_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CYCLE_RESULT_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn unresolved_bounded_cancellable(
    snapshot: &GraphSnapshot,
    request: &UnresolvedRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Vec<UnresolvedResult>> {
    unresolved_bounded_with_cancellation(snapshot, request, &mut || cancellation.is_cancelled())
}

fn unresolved_bounded_with_cancellation(
    snapshot: &GraphSnapshot,
    request: &UnresolvedRequest,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<Vec<UnresolvedResult>> {
    unresolved_bounded_with_budget(
        snapshot,
        request,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        is_cancelled,
    )
}

/// Lists unresolved sites. Indexing the snapshot's evidence, edges,
/// correlations, coverage, and sites, and materializing the results, count
/// against `scan_maximum`. The request's `max_traversal` bounds the number of
/// unresolved sites the caller returns: one page of a paged listing, or every
/// match of an unpaged one (Issue #617). It is checked before any
/// site is materialized, so its error reports that number.
pub(crate) fn unresolved_bounded_with_budget(
    snapshot: &GraphSnapshot,
    request: &UnresolvedRequest,
    scan_maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<Vec<UnresolvedResult>> {
    let maximum = scan_maximum;
    let mut work = 0;

    // Identify unresolved sites first so we only retain `&EvidenceRecord`s for
    // matching unresolved sites while still checking per-site bounds across the
    // full snapshot for exact limit parity.
    let mut selected = Vec::new();
    let mut selected_ids = HashSet::<&str>::new();
    for site in &snapshot.sites {
        phase_step(&mut work, maximum, is_cancelled)?;
        if site.resolution_status != "unresolved" || !filter_allows(request.kinds(), &site.kind) {
            continue;
        }
        selected_ids.insert(site.id.as_str());
        selected.push(site);
    }

    let mut site_evidence_counts = HashMap::<&str, usize>::new();
    let mut evidence = BTreeMap::<&str, Vec<&EvidenceRecord>>::new();
    for item in &snapshot.evidence {
        phase_step(&mut work, maximum, is_cancelled)?;
        if item.owner_type == "site" {
            let owner_id = item.owner_id.as_str();
            let count = site_evidence_counts.entry(owner_id).or_default();
            if *count >= MAX_UNRESOLVED_EVIDENCE_PER_SITE {
                return Err(DepgraphServiceError::ResourceExhausted);
            }
            *count += 1;
            if selected_ids.contains(owner_id) {
                evidence.entry(owner_id).or_default().push(item);
            }
        }
    }
    for records in evidence.values_mut() {
        if is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        records.sort_by(|left, right| {
            left.ordinal
                .cmp(&right.ordinal)
                .then(left.kind.cmp(&right.kind))
                .then(left.path.cmp(&right.path))
                .then(left.start_line.cmp(&right.start_line))
                .then(left.start_column.cmp(&right.start_column))
        });
    }
    let mut phases = HashMap::<&str, Vec<&str>>::new();
    for edge in &snapshot.edges {
        phase_step(&mut work, maximum, is_cancelled)?;
        if let Some(site_id) = edge.site_id.as_deref() {
            let site_phases = phases.entry(site_id).or_default();
            let phase = edge.phase.as_str();
            if !site_phases.contains(&phase) {
                if site_phases.len() >= MAX_UNRESOLVED_PHASES {
                    return Err(DepgraphServiceError::ResourceExhausted);
                }
                site_phases.push(phase);
            }
        }
    }
    let mut correlations = HashMap::<&str, &ProfileCorrelationRecord>::new();
    for correlation in &snapshot.profile_matrix.correlations {
        phase_step(&mut work, maximum, is_cancelled)?;
        for site_id in correlation.site_ids_by_phase.values().flatten() {
            phase_step(&mut work, maximum, is_cancelled)?;
            if correlations.insert(site_id.as_str(), correlation).is_some() {
                return Err(DepgraphServiceError::Integrity);
            }
        }
    }
    let phase_coverage = phase_coverage_index_cancellable(
        &snapshot.profile_matrix.entries,
        &mut work,
        maximum,
        is_cancelled,
    )?;

    for site in &selected {
        if site.target_ids.len() > MAX_UNRESOLVED_TARGETS_PER_SITE {
            return Err(DepgraphServiceError::ResourceExhausted);
        }
    }

    // Only the sites the caller returns count against max_traversal: a paged
    // listing returns at most one page of them, and an unpaged one all of
    // them. Every match is still selected, ordered, and materialized for the
    // total, the summary, and stable cursors, which the snapshot-wide budget
    // above bounds.
    let returned = request
        .page_items()
        .map_or(selected.len(), |page_items| page_items.min(selected.len()));
    if returned > request.max_traversal() {
        return Err(DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::MaxTraversal,
            saturating_u64(request.max_traversal()),
            Some(saturating_u64(returned)),
        ));
    }

    let mut finalization = UnresolvedFinalization::new(&mut work, maximum, is_cancelled);
    let mut ordered_items = BTreeMap::new();
    for site in selected {
        let correlation = correlations.get(site.id.as_str()).copied();
        let site_evidence = evidence
            .remove(site.id.as_str())
            .map(|records| {
                records
                    .into_iter()
                    .map(evidence_without_unlocated_targets)
                    .collect()
            })
            .unwrap_or_default();
        let mut site_phases = phases.remove(site.id.as_str()).unwrap_or_default();
        site_phases.sort_unstable();
        let result = unresolved_result(
            site,
            site_evidence,
            site_phases,
            correlation,
            &phase_coverage,
            &mut finalization,
        )?;
        finalization.step()?;
        if ordered_items.insert(site.id.as_str(), result).is_some() {
            return Err(DepgraphServiceError::Integrity);
        }
        #[cfg(test)]
        UNRESOLVED_ORDERED_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let mut items = Vec::with_capacity(ordered_items.len());
    for item in ordered_items.into_values() {
        finalization.step()?;
        items.push(item);
        #[cfg(test)]
        UNRESOLVED_ORDERED_MATERIALIZATION_VISITS
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(items)
}

fn unresolved_result(
    site: &SiteRecord,
    evidence: Vec<EvidenceRecord>,
    phases: Vec<&str>,
    correlation: Option<&ProfileCorrelationRecord>,
    phase_coverage: &BTreeMap<&str, &BTreeMap<String, PhaseCoverageRecord>>,
    finalization: &mut UnresolvedFinalization<'_>,
) -> DepgraphServiceResult<UnresolvedResult> {
    let coverage = correlation
        .and_then(|item| {
            phase_coverage
                .get(item.effective_profile_id.as_str())
                .copied()
        })
        .map(|coverage| clone_phase_coverage_cancellable(coverage, finalization))
        .transpose()?
        .unwrap_or_default();
    let observed_difference_reasons = correlation
        .map(|item| clone_correlation_reasons_cancellable(&item.difference_reasons, finalization))
        .transpose()?
        .unwrap_or_default();
    finalization.check_cancelled()?;
    Ok(UnresolvedResult {
        site: site.clone(),
        evidence,
        phases: phases.into_iter().map(str::to_owned).collect(),
        effective_profile_id: correlation.map(|item| item.effective_profile_id.clone()),
        correlation_status: correlation.map(|item| item.status.clone()),
        observed_difference_reasons,
        phase_coverage: coverage,
    })
}

struct UnresolvedFinalization<'a> {
    work: &'a mut usize,
    maximum: usize,
    is_cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> UnresolvedFinalization<'a> {
    fn new(work: &'a mut usize, maximum: usize, is_cancelled: &'a mut dyn FnMut() -> bool) -> Self {
        Self {
            work,
            maximum,
            is_cancelled,
        }
    }

    fn check_cancelled(&mut self) -> DepgraphServiceResult<()> {
        if (self.is_cancelled)() {
            return Err(DepgraphServiceError::Cancelled);
        }
        Ok(())
    }

    fn step(&mut self) -> DepgraphServiceResult<()> {
        self.check_cancelled()?;
        if *self.work >= self.maximum {
            return Err(snapshot_scan_limit(self.maximum));
        }
        *self.work += 1;
        Ok(())
    }
}

fn phase_coverage_index_cancellable<'a>(
    entries: &'a [ProfileMatrixEntryRecord],
    preprocessing: &mut usize,
    maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<BTreeMap<&'a str, &'a BTreeMap<String, PhaseCoverageRecord>>> {
    #[cfg(test)]
    PHASE_COVERAGE_INDEX_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut index = BTreeMap::new();
    for entry in entries {
        if is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        if *preprocessing >= maximum {
            return Err(snapshot_scan_limit(maximum));
        }
        *preprocessing += 1;
        #[cfg(test)]
        PHASE_COVERAGE_ENTRY_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if entry.phase_coverage.len() > maximum {
            return Err(snapshot_scan_limit(maximum));
        }
        if !index.contains_key(entry.id.as_str()) && index.len() >= maximum {
            return Err(snapshot_scan_limit(maximum));
        }
        index
            .entry(entry.id.as_str())
            .or_insert(&entry.phase_coverage);
    }
    if is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    Ok(index)
}

fn clone_phase_coverage_cancellable(
    coverage: &BTreeMap<String, PhaseCoverageRecord>,
    finalization: &mut UnresolvedFinalization<'_>,
) -> DepgraphServiceResult<BTreeMap<String, PhaseCoverageRecord>> {
    let mut cloned = BTreeMap::new();
    for (phase, record) in coverage {
        finalization.step()?;
        #[cfg(test)]
        PHASE_COVERAGE_MATERIALIZATION_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        cloned.insert(phase.clone(), record.clone());
    }
    Ok(cloned)
}

fn clone_correlation_reasons_cancellable(
    reasons: &[String],
    finalization: &mut UnresolvedFinalization<'_>,
) -> DepgraphServiceResult<Vec<String>> {
    if reasons.len() > MAX_UNRESOLVED_CORRELATION_REASONS {
        return Err(DepgraphServiceError::ResourceExhausted);
    }
    let mut cloned = Vec::with_capacity(reasons.len());
    for reason in reasons {
        finalization.step()?;
        #[cfg(test)]
        CORRELATION_REASON_MATERIALIZATION_VISITS
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        cloned.push(reason.clone());
    }
    Ok(cloned)
}

#[cfg(test)]
static PHASE_COVERAGE_INDEX_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PHASE_COVERAGE_ENTRY_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PHASE_COVERAGE_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CORRELATION_REASON_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static UNRESOLVED_ORDERED_INSERT_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static UNRESOLVED_ORDERED_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn validate_selector(selector: &str) -> DepgraphServiceResult<()> {
    if selector.trim().is_empty()
        || selector.len() > MAX_GRAPH_SELECTOR_BYTES
        || selector.chars().any(char::is_control)
    {
        return Err(DepgraphServiceError::InvalidInput);
    }
    if selector.starts_with("path:") {
        RepositoryPathSelector::parse(selector)?;
    } else if let Some(value) = selector.strip_prefix("file:") {
        crate::query::file_selector_path(value)?;
    }
    Ok(())
}

fn validate_filter(filter: &GraphQueryFilter) -> DepgraphServiceResult<()> {
    for values in [
        &filter.phases,
        &filter.profiles,
        &filter.sessions,
        &filter.environments,
    ] {
        validate_string_filter(values)?;
    }
    Ok(())
}

/// Loads the pinned snapshot. A completed snapshot is shared with the read
/// cache of a long-lived reader instead of being copied (Issue #599).
pub(crate) fn load_pinned_snapshot(
    request: &mut SnapshotReadRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<std::sync::Arc<GraphSnapshot>> {
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    let snapshot_id = request.snapshot_id().as_str().to_owned();
    let attempt_id = request.snapshot_id().attempt_id().map(str::to_owned);
    let cancellation_check = cancellation.clone();
    let loaded = request.store().interruptible_read(
        move || cancellation_check.is_cancelled(),
        |store| match attempt_id {
            Some(attempt_id) => store.load_snapshot(&attempt_id).map(std::sync::Arc::new),
            None => store.load_completed_snapshot_shared(&snapshot_id),
        },
    );
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    loaded.map_err(DepgraphServiceError::store_operation)
}

pub(crate) fn explain_path_bounded(
    snapshot: &GraphSnapshot,
    request: &ExplainPathRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<(WhyResult, u64)> {
    let from = resolve_selector_bounded_cancellable(
        snapshot,
        request.from(),
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || cancellation.is_cancelled(),
    )
    .map_err(|source| {
        graph_query_service_error(tag_selector_argument(source, "from"), cancellation)
    })?;
    let to = resolve_selector_bounded_cancellable(
        snapshot,
        request.to(),
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || cancellation.is_cancelled(),
    )
    .map_err(|source| {
        graph_query_service_error(tag_selector_argument(source, "to"), cancellation)
    })?;
    if from.id == to.id {
        return Ok((
            WhyResult {
                from,
                to,
                path_found: true,
                steps: Vec::new(),
            },
            0,
        ));
    }

    // Building the adjacency reads every snapshot edge once, so it is bounded
    // by the snapshot-wide preprocessing budget. `max_traversal` bounds only
    // the edges the search visits, as it does for dependency traversals.
    let adjacency = canonical_outgoing_adjacency(
        snapshot,
        request.filter(),
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        cancellation,
    )?;
    let mut queue = VecDeque::from([from.id.clone()]);
    let mut seen = BTreeSet::from([from.id.clone()]);
    let mut predecessor = HashMap::<String, &EdgeRecord>::new();
    let mut traversed_edges = 0_usize;

    while let Some(node_id) = queue.pop_front() {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        for edge in adjacency
            .get(node_id.as_str())
            .into_iter()
            .flat_map(|edges| edges.values())
        {
            if cancellation.is_cancelled() {
                return Err(DepgraphServiceError::Cancelled);
            }
            if traversed_edges >= request.max_traversal() {
                return Err(DepgraphServiceError::resource_limit(
                    DepgraphResourceLimit::MaxTraversal,
                    saturating_u64(request.max_traversal()),
                    Some(saturating_u64(traversed_edges)),
                ));
            }
            traversed_edges += 1;
            if seen.insert(edge.target.clone()) {
                predecessor.insert(edge.target.clone(), edge);
                if edge.target == to.id {
                    let steps = reconstruct_path(
                        snapshot,
                        request.filter(),
                        &from.id,
                        &to.id,
                        &predecessor,
                        cancellation,
                    )?;
                    return Ok((
                        WhyResult {
                            from,
                            to,
                            path_found: true,
                            steps,
                        },
                        traversed_edges
                            .try_into()
                            .map_err(|_| DepgraphServiceError::ResourceExhausted)?,
                    ));
                }
                queue.push_back(edge.target.clone());
            }
        }
    }

    Ok((
        WhyResult {
            from,
            to,
            path_found: false,
            steps: Vec::new(),
        },
        traversed_edges
            .try_into()
            .map_err(|_| DepgraphServiceError::ResourceExhausted)?,
    ))
}

fn canonical_outgoing_adjacency<'a>(
    snapshot: &'a GraphSnapshot,
    filter: &GraphQueryFilter,
    max_inspected_edges: usize,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<CanonicalAdjacency<'a>> {
    let mut ordered = BTreeMap::<&str, BTreeMap<(&str, &str), &EdgeRecord>>::new();
    for (inspected_edges, edge) in snapshot.edges.iter().enumerate() {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        if inspected_edges >= max_inspected_edges {
            return Err(DepgraphServiceError::resource_limit(
                DepgraphResourceLimit::PreprocessingWorkItems,
                saturating_u64(max_inspected_edges),
                None,
            ));
        }
        if filter.matches_edge(snapshot, edge) {
            ordered
                .entry(edge.source.as_str())
                .or_default()
                .insert((edge.target.as_str(), edge.id.as_str()), edge);
        }
    }
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    Ok(ordered)
}

fn reconstruct_path(
    snapshot: &GraphSnapshot,
    filter: &GraphQueryFilter,
    from: &str,
    to: &str,
    predecessor: &HashMap<String, &EdgeRecord>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Vec<PathStep>> {
    let mut current = to;
    let mut reversed = Vec::new();
    while current != from {
        if cancellation.is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        if reversed.len() >= MAX_DEPENDENCY_PATH_STEPS {
            return Err(DepgraphServiceError::ResourceExhausted);
        }
        let edge = predecessor
            .get(current)
            .ok_or(DepgraphServiceError::Integrity)?;
        reversed.push(*edge);
        current = &edge.source;
    }
    reversed.reverse();
    materialize_path_steps_bounded_cancellable(
        snapshot,
        filter,
        &reversed,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || cancellation.is_cancelled(),
    )
    .map_err(|source| graph_query_service_error(source, cancellation))
}

fn path_page_items(
    snapshot: &GraphSnapshot,
    path: &WhyResult,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Vec<TraversalPageItem>> {
    path_page_items_with_limit(
        snapshot,
        path,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || cancellation.is_cancelled(),
    )
}

fn path_page_items_with_limit(
    snapshot: &GraphSnapshot,
    path: &WhyResult,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> DepgraphServiceResult<Vec<TraversalPageItem>> {
    let mut work = PathEndpointWork::new(maximum_work);
    if path.steps.is_empty() {
        work.check_cancelled(is_cancelled)?;
        return Ok(Vec::new());
    }
    let mut needed = BTreeSet::new();
    for step in &path.steps {
        work.step(is_cancelled)?;
        if step.edge.source.is_empty() || step.edge.target.is_empty() {
            return Err(DepgraphServiceError::Integrity);
        }
        needed.insert(step.edge.source.as_str());
        needed.insert(step.edge.target.as_str());
    }
    let mut nodes = BTreeMap::new();
    for node in &snapshot.nodes {
        work.step(is_cancelled)?;
        #[cfg(test)]
        PATH_ENDPOINT_NODE_SCAN_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if needed.contains(node.id.as_str()) {
            work.step(is_cancelled)?;
            if nodes.insert(node.id.as_str(), node).is_some() {
                return Err(DepgraphServiceError::Integrity);
            }
        }
    }
    if nodes.len() != needed.len() {
        return Err(DepgraphServiceError::Integrity);
    }
    let mut items = Vec::with_capacity(path.steps.len());
    for step in &path.steps {
        work.step(is_cancelled)?;
        let source = nodes
            .get(step.edge.source.as_str())
            .ok_or(DepgraphServiceError::Integrity)?;
        let target = nodes
            .get(step.edge.target.as_str())
            .ok_or(DepgraphServiceError::Integrity)?;
        items.push(TraversalPageItem {
            source: (*source).clone(),
            target: (*target).clone(),
            step: step.clone(),
        });
        #[cfg(test)]
        PATH_ENDPOINT_ITEM_MATERIALIZATION_VISITS
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(items)
}

struct PathEndpointWork {
    used: usize,
    maximum: usize,
}

impl PathEndpointWork {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn check_cancelled(
        &self,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> DepgraphServiceResult<()> {
        if is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        Ok(())
    }

    fn step(&mut self, is_cancelled: &mut impl FnMut() -> bool) -> DepgraphServiceResult<()> {
        self.check_cancelled(is_cancelled)?;
        if self.used >= self.maximum {
            return Err(DepgraphServiceError::ResourceExhausted);
        }
        self.used += 1;
        #[cfg(test)]
        PATH_ENDPOINT_WORK_ITEMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
static PATH_ENDPOINT_WORK_ITEMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PATH_ENDPOINT_NODE_SCAN_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PATH_ENDPOINT_ITEM_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use depgraph_store::{
        CoverageRecord, EdgeRecord, GraphSnapshot, NodeRecord, PhaseCoverageRecord,
        ProfileCorrelationRecord, ProfileMatrixEntryRecord, ScanRecord,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn issue_317_path_selectors_use_the_portable_repository_path_contract() {
        for selector in [
            "file:src/lib.rs",
            "file://src/lib.rs",
            "path:src/lib.rs",
            "path:generated/not-present.rs",
            "id:path:src/lib.rs",
            "symbol:crate::module",
        ] {
            validate_selector(selector)
                .unwrap_or_else(|error| panic!("valid selector {selector:?}: {error:?}"));
        }

        for selector in [
            "file:",
            "file:/etc/passwd",
            "file:../secret",
            "file:src//lib.rs",
            "file:src/./lib.rs",
            "file:C:/Windows/win.ini",
            "path:",
            "path:/etc/passwd",
            "path:../outside.rs",
            "path:src/../../outside.rs",
            r"path:C:\Windows\win.ini",
            "path:C:/Windows/win.ini",
            r"path:\\server\share\secret.rs",
            "path:nested/file.rs:private",
            "path:nested/CON.rs",
            "path:nested/file.rs.",
        ] {
            assert!(
                matches!(
                    validate_selector(selector),
                    Err(DepgraphServiceError::InvalidRepositoryPath { .. })
                ),
                "portable path selector accepted {selector:?}"
            );
        }
    }

    #[test]
    fn impact_requests_validate_edge_kind_lists() -> anyhow::Result<()> {
        let mut filters = ImpactFilters::new(None, vec![], vec![], 10, 10)?;
        filters.edge_kinds = vec!["imports".to_owned(); MAX_GRAPH_FILTER_ITEMS + 1];
        assert!(matches!(
            ChangedSetImpactRequest::try_new("HEAD", filters.clone()),
            Err(DepgraphServiceError::InvalidInput)
        ));
        filters.edge_kinds.clear();
        filters.exclude_edge_kinds = vec!["invalid\nkind".to_owned()];
        assert!(matches!(
            ImpactRequest::try_new("file:src/lib.rs", None, filters),
            Err(DepgraphServiceError::InvalidInput)
        ));
        Ok(())
    }

    #[test]
    fn changed_set_preprocessing_errors_map_to_resource_exhausted_with_cancellation_precedence() {
        let cancellation = CancellationToken::new();
        let resource = impact_changed_set_service_error(
            crate::impact::changed_set_preprocessing_exhausted_for_test(),
            &cancellation,
        );
        // The changed-set bound is named (Issue #581).
        assert!(matches!(
            resource,
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::ChangedPaths,
                maximum: 100_000,
                observed: None,
            }
        ));

        let ordinary = impact_changed_set_service_error(
            anyhow::anyhow!("invalid Git ref"),
            &CancellationToken::new(),
        );
        assert!(matches!(ordinary, DepgraphServiceError::GraphQuery { .. }));

        cancellation.cancel();
        let cancelled = impact_changed_set_service_error(
            crate::impact::changed_set_preprocessing_exhausted_for_test(),
            &cancellation,
        );
        assert!(matches!(cancelled, DepgraphServiceError::Cancelled));
    }

    static SERVICE_GRAPH_COUNTER_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset_cycle_counters() {
        for counter in [
            &CYCLE_PREPROCESSING_WORK,
            &CYCLE_TRAVERSAL_WORK,
            &CYCLE_FINALIZATION_WORK,
            &CYCLE_EDGE_VISITS,
            &CYCLE_ADJACENCY_INSERT_VISITS,
            &CYCLE_COMPONENT_INSERT_VISITS,
            &CYCLE_RESULT_MATERIALIZATION_VISITS,
        ] {
            counter.store(0, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn cycle_snapshot(component_count: usize, component_size: usize) -> GraphSnapshot {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for component in 0..component_count {
            for index in 0..component_size {
                let id = format!("file:{component:02}:{index:02}");
                nodes.push(NodeRecord {
                    id: id.clone(),
                    kind: "file".to_owned(),
                    locator: format!("id:{id}"),
                    display_name: id,
                    properties: json!({}),
                });
                edges.push(EdgeRecord {
                    id: format!("edge:{component:02}:{index:02}"),
                    site_id: None,
                    source: format!("file:{component:02}:{index:02}"),
                    target: format!("file:{component:02}:{:02}", (index + 1) % component_size),
                    kind: "imports".to_owned(),
                    phase: "source".to_owned(),
                    environment: "host".to_owned(),
                    profile_id: "fixture:profile".to_owned(),
                    resolution_status: "resolved".to_owned(),
                    precision: "exact".to_owned(),
                    condition: json!({"op":"all","conditions":[]}),
                    generated: false,
                });
            }
        }
        GraphSnapshot {
            scan: ScanRecord {
                id: "scan:cycles".to_owned(),
                root: ".".to_owned(),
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
            nodes,
            sites: Vec::new(),
            edges,
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: Default::default(),
            analysis_dependency_coverage: None,
        }
    }

    #[test]
    fn dependency_service_rejects_adjacency_scan_overflow_without_partial_result() {
        let snapshot = cycle_snapshot(1, 3);
        let execution = crate::query::traverse_bounded_filtered_cancellable_with_adjacency_limit(
            &snapshot,
            "id:file:00:00",
            true,
            false,
            &GraphQueryFilter::default(),
            &EdgeKindFilter::unrestricted(),
            100,
            1,
            || false,
        )
        .expect("bounded query reports its incomplete execution");
        assert!(!execution.complete);
        assert!(matches!(
            ensure_dependency_traversal_complete(&execution, 100),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::AdjacencyEdgeInspection,
                maximum,
                observed: None,
            }) if maximum == crate::MAX_INTERACTIVE_QUERY_TRAVERSAL as u64
        ));
    }

    #[test]
    fn issue_565_traversal_limit_names_max_traversal_and_observed_visits() {
        let snapshot = cycle_snapshot(1, 3);
        let execution = crate::query::traverse_bounded_filtered_cancellable(
            &snapshot,
            "id:file:00:00",
            true,
            false,
            &GraphQueryFilter::default(),
            &EdgeKindFilter::unrestricted(),
            1,
            || false,
        )
        .expect("bounded query reports its incomplete execution");
        assert!(!execution.complete);
        let error = ensure_dependency_traversal_complete(&execution, 1).unwrap_err();
        assert!(matches!(
            error,
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::MaxTraversal,
                maximum: 1,
                observed: Some(1),
            }
        ));
        assert_eq!(
            error.category(),
            crate::service::DepgraphServiceErrorCategory::Resource
        );
        // The CLI message keeps its prefix and appends the bound.
        assert_eq!(
            error.to_string(),
            "request exhausted a service resource limit: max_traversal=1 (observed 1)"
        );
        assert_eq!(
            DepgraphResourceLimit::MaxTraversal.argument(),
            Some("max_traversal")
        );
        assert_eq!(
            DepgraphResourceLimit::AdjacencyEdgeInspection.argument(),
            None
        );
    }

    #[test]
    fn issue_565_selector_failures_are_typed_tagged_and_keep_their_message() {
        let snapshot = cycle_snapshot(1, 3);
        let cancellation = CancellationToken::new();
        let missing = crate::query::resolve_selector(&snapshot, "path:src/missing.rs").unwrap_err();
        let message = format!("{missing:#}");
        let error =
            graph_query_service_error(tag_selector_argument(missing, "selector"), &cancellation);
        assert!(matches!(error, DepgraphServiceError::GraphQuery { .. }));
        assert_eq!(
            error.selector_failure(),
            Some(crate::SelectorFailure {
                kind: crate::SelectorFailureKind::NoMatch,
                argument: Some("selector"),
            })
        );
        let DepgraphServiceError::GraphQuery { source } = &error else {
            unreachable!();
        };
        assert_eq!(format!("{source:#}"), message);
        assert_eq!(
            message,
            "selector \"path:src/missing.rs\" did not match any node"
        );

        let exact = crate::query::resolve_selector(&snapshot, "file:00").unwrap_err();
        assert_eq!(
            crate::query::selector_failure(&exact).expect("未一致").kind,
            crate::SelectorFailureKind::NoMatch
        );
        // 接頭辞なしの部分一致が複数ある場合は引き続き曖昧とする。
        let ambiguous = crate::query::resolve_selector(&snapshot, "00").unwrap_err();
        let error =
            graph_query_service_error(tag_selector_argument(ambiguous, "from"), &cancellation);
        assert_eq!(
            error.selector_failure(),
            Some(crate::SelectorFailure {
                kind: crate::SelectorFailureKind::Ambiguous,
                argument: Some("from"),
            })
        );

        // Ordinary graph query errors are not selector failures.
        let ordinary = graph_query_service_error(anyhow::anyhow!("other"), &cancellation);
        assert_eq!(ordinary.selector_failure(), None);
    }

    fn unresolved_snapshot(site_count: usize) -> GraphSnapshot {
        let mut snapshot = cycle_snapshot(1, 2);
        snapshot.edges.clear();
        snapshot.sites = (0..site_count)
            .rev()
            .map(|index| {
                serde_json::from_value(json!({
                    "id": format!("site:{index:04}"),
                    "source": "file:00:00",
                    "kind": "import",
                    "specifier": format!("fixture:missing-{index:04}"),
                    "resolution_status": "unresolved",
                    "target_ids": [],
                    "profile_id": "fixture:profile",
                    "condition": {"op":"all","conditions":[]},
                    "precision": "exact",
                    "reason": "not_found"
                }))
                .expect("valid unresolved site")
            })
            .collect();
        snapshot
    }

    #[test]
    fn unresolved_items_leave_out_the_paths_for_the_policy() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("unresolved ordering test lock");
        let mut snapshot = unresolved_snapshot(1);
        snapshot.evidence = vec![
            serde_json::from_value(json!({
                "owner_type": "site",
                "owner_id": "site:0000",
                "ordinal": 0,
                "kind": "source",
                "extractor": "fixture",
                "extractor_version": "1.0",
                "path": "src/main.ts",
                "start_line": 1,
                "start_column": 1,
                "end_line": 1,
                "end_column": 2,
                "detail": null,
                "properties": {"kept": true, "unlocated_targets": {"packages": []}}
            }))
            .expect("valid evidence"),
        ];
        let request = UnresolvedRequest::try_new(Vec::new(), 1).expect("one site is admitted");
        let items = unresolved_bounded_with_budget(&snapshot, &request, 100, &mut || false)
            .expect("the site is unresolved");
        assert_eq!(items[0].evidence[0].properties, json!({"kept": true}));
    }

    fn path_correlation_snapshot(reason_count: usize, phase_count: usize) -> GraphSnapshot {
        let mut snapshot = cycle_snapshot(1, 2);
        snapshot.profile_matrix.correlations = vec![ProfileCorrelationRecord {
            id: "correlation:path".to_owned(),
            effective_profile_id: "effective:path".to_owned(),
            source: "file:00:00".to_owned(),
            kind: "imports".to_owned(),
            specifier: "file:00:01".to_owned(),
            status: "matched".to_owned(),
            condition_union: json!({"op":"all","conditions":[]}),
            conditions_by_phase: BTreeMap::new(),
            targets_by_phase: BTreeMap::new(),
            resolutions_by_phase: BTreeMap::new(),
            site_ids_by_phase: BTreeMap::new(),
            edge_ids_by_phase: BTreeMap::from([(
                "source".to_owned(),
                vec!["edge:00:00".to_owned()],
            )]),
            difference_reasons: (0..reason_count)
                .map(|index| format!("reason-{index:03}"))
                .collect(),
            diagnostic_id: None,
        }];
        let mut phase_coverage = BTreeMap::new();
        for index in 0..phase_count {
            phase_coverage.insert(format!("phase-{index:03}"), PhaseCoverageRecord::default());
        }
        snapshot.profile_matrix.entries = vec![ProfileMatrixEntryRecord {
            id: "effective:path".to_owned(),
            effective_input_id: "effective-input:path".to_owned(),
            language: "rust".to_owned(),
            profile_ids: Vec::new(),
            parent_profile_ids: Vec::new(),
            phases: Vec::new(),
            condition_union: json!({"op":"all","conditions":[]}),
            phase_coverage,
            selection_reasons: Vec::new(),
            axis_conflicts: Vec::new(),
        }];
        snapshot
    }

    fn reconstruct_fixture_path(snapshot: &GraphSnapshot) -> DepgraphServiceResult<Vec<PathStep>> {
        let edge = &snapshot.edges[0];
        let predecessor = HashMap::from([(edge.target.clone(), edge)]);
        reconstruct_path(
            snapshot,
            &GraphQueryFilter::default(),
            &edge.source,
            &edge.target,
            &predecessor,
            &CancellationToken::new(),
        )
    }

    #[test]
    fn path_correlation_public_caps_fail_closed_at_the_service_boundary() {
        let exact = path_correlation_snapshot(
            MAX_UNRESOLVED_CORRELATION_REASONS,
            crate::service_limits::MAX_GRAPH_PHASE_COVERAGE_ITEMS,
        );
        let exact = reconstruct_fixture_path(&exact).expect("exact public caps succeed");
        assert_eq!(exact.len(), 1);
        assert_eq!(
            exact[0].observed_difference_reasons.len(),
            MAX_UNRESOLVED_CORRELATION_REASONS
        );
        assert_eq!(
            exact[0].phase_coverage.len(),
            crate::service_limits::MAX_GRAPH_PHASE_COVERAGE_ITEMS
        );

        let reasons_over = path_correlation_snapshot(
            MAX_UNRESOLVED_CORRELATION_REASONS + 1,
            crate::service_limits::MAX_GRAPH_PHASE_COVERAGE_ITEMS,
        );
        assert!(matches!(
            reconstruct_fixture_path(&reasons_over),
            Err(DepgraphServiceError::ResourceExhausted)
        ));

        let phases_over = path_correlation_snapshot(
            MAX_UNRESOLVED_CORRELATION_REASONS,
            crate::service_limits::MAX_GRAPH_PHASE_COVERAGE_ITEMS + 1,
        );
        assert!(matches!(
            reconstruct_fixture_path(&phases_over),
            Err(DepgraphServiceError::ResourceExhausted)
        ));
    }

    fn matrix_entry(id: &str, sites: u64) -> ProfileMatrixEntryRecord {
        ProfileMatrixEntryRecord {
            id: id.to_owned(),
            effective_input_id: format!("input:{id}"),
            language: "rust".to_owned(),
            profile_ids: vec![id.to_owned()],
            parent_profile_ids: Vec::new(),
            phases: vec!["source".to_owned()],
            condition_union: json!({"op":"all","conditions":[]}),
            phase_coverage: BTreeMap::from([(
                "source".to_owned(),
                PhaseCoverageRecord {
                    sites,
                    ..PhaseCoverageRecord::default()
                },
            )]),
            selection_reasons: Vec::new(),
            axis_conflicts: Vec::new(),
        }
    }

    fn phase_coverage(count: usize) -> BTreeMap<String, PhaseCoverageRecord> {
        (0..count)
            .map(|index| {
                (
                    format!("phase-{index}"),
                    PhaseCoverageRecord {
                        sites: index as u64,
                        ..PhaseCoverageRecord::default()
                    },
                )
            })
            .collect()
    }

    #[test]
    fn phase_coverage_index_is_single_pass_bounded_cancellable_and_first_wins() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("phase coverage index test lock");
        let mut entries = (0..128)
            .map(|index| matrix_entry(&format!("profile:{index}"), index as u64))
            .collect::<Vec<_>>();
        entries.insert(1, matrix_entry("profile:0", u64::MAX));
        let initial_work = 7_usize;
        let exact_maximum = initial_work + entries.len();

        PHASE_COVERAGE_INDEX_BUILDS.store(0, std::sync::atomic::Ordering::Relaxed);
        PHASE_COVERAGE_ENTRY_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut work = initial_work;
        let index =
            phase_coverage_index_cancellable(&entries, &mut work, exact_maximum, &mut || false)
                .expect("the exact shared work bound must be accepted");
        assert_eq!(work, exact_maximum);
        assert_eq!(
            PHASE_COVERAGE_INDEX_BUILDS.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            PHASE_COVERAGE_ENTRY_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            entries.len()
        );
        assert_eq!(
            index["profile:0"]["source"].sites, 0,
            "duplicate effective profile IDs must retain the first matrix entry"
        );
        for site in 0..10_000 {
            let profile = format!("profile:{}", site % 128);
            assert!(index.contains_key(profile.as_str()));
        }
        assert_eq!(
            PHASE_COVERAGE_ENTRY_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            entries.len(),
            "per-site lookups must not rescan matrix entries"
        );

        let mut over_limit_entries = entries.clone();
        over_limit_entries.push(matrix_entry("profile:over-limit", 1));
        let mut work = initial_work;
        assert!(matches!(
            phase_coverage_index_cancellable(
                &over_limit_entries,
                &mut work,
                exact_maximum,
                &mut || false,
            )
            .expect_err("one entry above the shared work bound must fail closed"),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::PreprocessingWorkItems,
                maximum,
                observed: None,
            } if maximum == exact_maximum as u64
        ));

        PHASE_COVERAGE_ENTRY_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut work = 0_usize;
        let mut cancellation_checks = 0_usize;
        assert!(matches!(
            phase_coverage_index_cancellable(&entries, &mut work, entries.len(), &mut || {
                cancellation_checks += 1;
                cancellation_checks >= 4
            },)
            .expect_err("cancellation inside the matrix-entry scan must fail closed"),
            DepgraphServiceError::Cancelled
        ));
        assert_eq!(work, 3);
        assert_eq!(
            PHASE_COVERAGE_ENTRY_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            3
        );
    }

    #[test]
    fn phase_coverage_materialization_uses_one_cumulative_exact_work_bound() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("service graph counter test lock");
        let coverage = phase_coverage(8);
        let initial_work = 7_usize;
        let materializations = 16_usize;
        let exact_maximum = initial_work + coverage.len() * materializations;
        let mut work = initial_work;
        {
            let mut never_cancel = || false;
            let mut finalization =
                UnresolvedFinalization::new(&mut work, exact_maximum, &mut never_cancel);
            PHASE_COVERAGE_MATERIALIZATION_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
            for _ in 0..materializations {
                let cloned = clone_phase_coverage_cancellable(&coverage, &mut finalization)
                    .expect("the exact cumulative phase-materialization bound must be accepted");
                assert_eq!(cloned, coverage);
            }
        }
        assert_eq!(work, exact_maximum);
        assert_eq!(
            PHASE_COVERAGE_MATERIALIZATION_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            coverage.len() * materializations
        );
        {
            let mut never_cancel = || false;
            let mut finalization =
                UnresolvedFinalization::new(&mut work, exact_maximum, &mut never_cancel);
            assert!(matches!(
                clone_phase_coverage_cancellable(&coverage, &mut finalization)
                    .expect_err("the first phase above the cumulative work bound must fail closed"),
                DepgraphServiceError::ResourceLimitExceeded {
                    limit: DepgraphResourceLimit::PreprocessingWorkItems,
                    maximum,
                    observed: None,
                } if maximum == exact_maximum as u64
            ));
        }

        PHASE_COVERAGE_MATERIALIZATION_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut work = 0_usize;
        let mut checks = 0_usize;
        {
            let mut cancel_on_fourth_check = || {
                checks += 1;
                checks >= 4
            };
            let mut finalization =
                UnresolvedFinalization::new(&mut work, coverage.len(), &mut cancel_on_fourth_check);
            assert!(matches!(
                clone_phase_coverage_cancellable(&coverage, &mut finalization)
                    .expect_err("cancellation inside phase materialization must fail closed"),
                DepgraphServiceError::Cancelled
            ));
        }
        assert_eq!(work, 3);
        assert_eq!(
            PHASE_COVERAGE_MATERIALIZATION_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            3
        );
    }

    #[test]
    fn correlation_reason_materialization_enforces_cap_budget_order_and_cancellation() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("service graph counter test lock");
        let reasons = (0..MAX_UNRESOLVED_CORRELATION_REASONS)
            .map(|index| format!("reason-{index:02}"))
            .collect::<Vec<_>>();
        let initial_work = 5_usize;
        let exact_maximum = initial_work + reasons.len();
        let mut work = initial_work;
        CORRELATION_REASON_MATERIALIZATION_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
        let cloned = {
            let mut never_cancel = || false;
            let mut finalization =
                UnresolvedFinalization::new(&mut work, exact_maximum, &mut never_cancel);
            clone_correlation_reasons_cancellable(&reasons, &mut finalization)
                .expect("exactly 16 reasons must materialize")
        };
        assert_eq!(cloned, reasons, "reason order must be preserved");
        assert_eq!(work, exact_maximum);
        assert_eq!(
            CORRELATION_REASON_MATERIALIZATION_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            MAX_UNRESOLVED_CORRELATION_REASONS
        );

        let mut over_limit = reasons.clone();
        over_limit.push("reason-over-limit".to_owned());
        let mut work = 0_usize;
        let mut cancellation_checks = 0_usize;
        let mut cancellation = || {
            cancellation_checks += 1;
            false
        };
        {
            let mut finalization =
                UnresolvedFinalization::new(&mut work, usize::MAX, &mut cancellation);
            assert!(matches!(
                clone_correlation_reasons_cancellable(&over_limit, &mut finalization)
                    .expect_err("reason 17 must return no partial vector"),
                DepgraphServiceError::ResourceExhausted
            ));
        }
        assert_eq!(work, 0, "oversize input is rejected before materialization");
        assert_eq!(
            cancellation_checks, 0,
            "oversize input is rejected before iterating"
        );

        CORRELATION_REASON_MATERIALIZATION_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut work = 0_usize;
        let mut cancel_during_copy = || {
            CORRELATION_REASON_MATERIALIZATION_VISITS.load(std::sync::atomic::Ordering::Relaxed)
                >= 3
        };
        {
            let mut finalization =
                UnresolvedFinalization::new(&mut work, reasons.len(), &mut cancel_during_copy);
            assert!(matches!(
                clone_correlation_reasons_cancellable(&reasons, &mut finalization)
                    .expect_err("cancellation during reason copy must return no partial vector"),
                DepgraphServiceError::Cancelled
            ));
        }
        assert_eq!(work, 3);
        assert_eq!(
            CORRELATION_REASON_MATERIALIZATION_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            3
        );
    }

    #[test]
    fn unresolved_results_are_incrementally_ordered_tightly_bounded_and_cancellable() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("unresolved ordering test lock");
        let site_count = 32_usize;
        let snapshot = unresolved_snapshot(site_count);
        // One scan step per site, one ordered insertion and one
        // materialization per returned site.
        let exact_work = site_count * 3;
        let request = UnresolvedRequest::try_new(Vec::new(), site_count)
            .expect("max_traversal admits exactly the matching sites");
        let reset = || {
            UNRESOLVED_ORDERED_INSERT_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
            UNRESOLVED_ORDERED_MATERIALIZATION_VISITS
                .store(0, std::sync::atomic::Ordering::Relaxed);
        };

        reset();
        let items = unresolved_bounded_with_budget(&snapshot, &request, exact_work, &mut || false)
            .expect("the exact unresolved scan bound succeeds");
        assert_eq!(items.len(), site_count);
        assert!(
            items
                .windows(2)
                .all(|pair| pair[0].site.id < pair[1].site.id)
        );
        assert_eq!(
            UNRESOLVED_ORDERED_INSERT_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            site_count
        );
        assert_eq!(
            UNRESOLVED_ORDERED_MATERIALIZATION_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            site_count
        );

        reset();
        assert!(matches!(
            unresolved_bounded_with_budget(&snapshot, &request, exact_work - 1, &mut || false)
                .expect_err("one scan work item above the bound returns no result"),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::PreprocessingWorkItems,
                maximum,
                observed: None,
            } if maximum == (exact_work - 1) as u64
        ));

        // Issue #617: max_traversal bounds the matching sites, and is checked
        // before any of them is materialized.
        reset();
        let below = UnresolvedRequest::try_new(Vec::new(), site_count - 1)
            .expect("one-below unresolved request");
        assert!(matches!(
            unresolved_bounded_cancellable(&snapshot, &below, &CancellationToken::new())
                .expect_err("one matching site above max_traversal returns no result"),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::MaxTraversal,
                maximum,
                observed: Some(observed),
            } if maximum == (site_count - 1) as u64 && observed == site_count as u64
        ));
        assert_eq!(
            UNRESOLVED_ORDERED_INSERT_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let mut filtered = unresolved_snapshot(site_count);
        filtered.sites[0].kind = "dynamic_import".to_owned();
        let only_dynamic = UnresolvedRequest::try_new(vec!["dynamic_import".to_owned()], 1)
            .expect("kind-filtered request");
        assert_eq!(
            unresolved_bounded_cancellable(&filtered, &only_dynamic, &CancellationToken::new())
                .expect("only the filtered kind counts against max_traversal")
                .len(),
            1
        );

        // A paged listing counts only the sites one page returns against
        // max_traversal, and still lists every match for the total.
        reset();
        let paged = UnresolvedRequest::try_new(Vec::new(), 10)
            .and_then(|request| request.with_page_items(10))
            .expect("paged unresolved request");
        assert_eq!(
            unresolved_bounded_cancellable(&snapshot, &paged, &CancellationToken::new())
                .expect("a page within max_traversal succeeds although more sites match")
                .len(),
            site_count
        );
        let wide_page = UnresolvedRequest::try_new(Vec::new(), 10)
            .and_then(|request| request.with_page_items(11))
            .expect("page wider than max_traversal");
        assert!(matches!(
            unresolved_bounded_cancellable(&snapshot, &wide_page, &CancellationToken::new())
                .expect_err("a page wider than max_traversal returns no result"),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::MaxTraversal,
                maximum: 10,
                observed: Some(11),
            }
        ));
        let page_beyond_matches = UnresolvedRequest::try_new(Vec::new(), site_count)
            .and_then(|request| request.with_page_items(site_count + 100))
            .expect("page wider than the matches");
        assert_eq!(
            unresolved_bounded_cancellable(
                &snapshot,
                &page_beyond_matches,
                &CancellationToken::new()
            )
            .expect("a page counts at most the matching sites")
            .len(),
            site_count
        );
        assert!(matches!(
            UnresolvedRequest::try_new(Vec::new(), 1)
                .and_then(|request| request.with_page_items(0))
                .expect_err("an empty page is rejected"),
            DepgraphServiceError::InvalidInput
        ));

        for (counter, stage) in [
            (&UNRESOLVED_ORDERED_INSERT_VISITS, "ordered insertion"),
            (
                &UNRESOLVED_ORDERED_MATERIALIZATION_VISITS,
                "ordered materialization",
            ),
        ] {
            reset();
            let result = unresolved_bounded_with_cancellation(&snapshot, &request, &mut || {
                counter.load(std::sync::atomic::Ordering::Relaxed) >= 3
            });
            assert!(
                matches!(result, Err(DepgraphServiceError::Cancelled)),
                "stage: {stage}"
            );
            assert_eq!(
                counter.load(std::sync::atomic::Ordering::Relaxed),
                3,
                "stage: {stage}"
            );
        }

        let mut duplicate = unresolved_snapshot(2);
        duplicate.sites.push(duplicate.sites[0].clone());
        let request =
            UnresolvedRequest::try_new(Vec::new(), 100).expect("duplicate-site unresolved request");
        assert!(matches!(
            unresolved_bounded_cancellable(&duplicate, &request, &CancellationToken::new())
                .expect_err("duplicate site IDs must not overwrite an earlier result"),
            DepgraphServiceError::Integrity
        ));
    }

    #[test]
    fn unresolved_phase_aggregation_accepts_four_distinct_and_rejects_the_fifth() {
        // Unresolved listing bumps the shared ordering counters.
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("service graph counter test lock");
        let edge = |index: usize, phase: &str| EdgeRecord {
            id: format!("edge:phase:{index}"),
            site_id: Some("site:0000".to_owned()),
            source: "file:00:00".to_owned(),
            target: "file:00:01".to_owned(),
            kind: "imports".to_owned(),
            phase: phase.to_owned(),
            environment: "host".to_owned(),
            profile_id: "fixture:profile".to_owned(),
            resolution_status: "unresolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({"op":"all","conditions":[]}),
            generated: false,
        };
        let request = UnresolvedRequest::try_new(Vec::new(), 100).expect("bounded request");
        let mut exact = unresolved_snapshot(1);
        exact.edges = ["source", "semantic", "build", "runtime", "source"]
            .into_iter()
            .enumerate()
            .map(|(index, phase)| edge(index, phase))
            .collect();
        let items = unresolved_bounded_cancellable(&exact, &request, &CancellationToken::new())
            .expect("four distinct phases and a duplicate succeed");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].phases.len(), MAX_UNRESOLVED_PHASES);

        let mut over = exact;
        over.edges.push(edge(over.edges.len(), "fifth"));
        assert!(matches!(
            unresolved_bounded_cancellable(&over, &request, &CancellationToken::new()),
            Err(DepgraphServiceError::ResourceExhausted)
        ));
    }

    #[test]
    fn path_endpoints_are_scanned_once_only_when_steps_exist_and_are_tightly_bounded() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("path endpoint test lock");
        let node_count = 128_usize;
        let mut snapshot = cycle_snapshot(1, 2);
        snapshot.edges.clear();
        snapshot.nodes = (0..node_count)
            .map(|index| NodeRecord {
                id: format!("path:{index:04}"),
                kind: "file".to_owned(),
                locator: format!("id:path:{index:04}"),
                display_name: format!("path-{index:04}"),
                properties: json!({}),
            })
            .collect();
        let from = snapshot.nodes[0].clone();
        let to = snapshot.nodes[node_count - 1].clone();
        let reset = || {
            PATH_ENDPOINT_WORK_ITEMS.store(0, std::sync::atomic::Ordering::Relaxed);
            PATH_ENDPOINT_NODE_SCAN_VISITS.store(0, std::sync::atomic::Ordering::Relaxed);
            PATH_ENDPOINT_ITEM_MATERIALIZATION_VISITS
                .store(0, std::sync::atomic::Ordering::Relaxed);
        };

        let zero_request = ExplainPathRequest::try_new(
            format!("id:{}", from.id),
            format!("id:{}", from.id),
            GraphQueryFilter::default(),
            1_000,
        )
        .expect("zero-step request");
        let (zero_step, traversed) =
            explain_path_bounded(&snapshot, &zero_request, &CancellationToken::new())
                .expect("zero-step service path");
        assert_eq!(traversed, 0);
        assert!(zero_step.steps.is_empty());
        reset();
        let items = path_page_items_with_limit(&snapshot, &zero_step, 1, &mut || false)
            .expect("zero-step path needs no snapshot-wide endpoint index");
        assert!(items.is_empty());
        assert_eq!(
            PATH_ENDPOINT_NODE_SCAN_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(
            PATH_ENDPOINT_WORK_ITEMS.load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        let path = WhyResult {
            from: from.clone(),
            to: to.clone(),
            path_found: true,
            steps: vec![PathStep {
                edge: EdgeRecord {
                    id: "edge:path".to_owned(),
                    site_id: None,
                    source: from.id.clone(),
                    target: to.id.clone(),
                    kind: "imports".to_owned(),
                    phase: "source".to_owned(),
                    environment: "host".to_owned(),
                    profile_id: "fixture:profile".to_owned(),
                    resolution_status: "resolved".to_owned(),
                    precision: "exact".to_owned(),
                    condition: json!({"op":"all","conditions":[]}),
                    generated: false,
                },
                condition_text: "all".to_owned(),
                evidence: Vec::new(),
                effective_profile_id: None,
                correlation_status: None,
                observed_difference_reasons: Vec::new(),
                phase_coverage: BTreeMap::new(),
            }],
        };
        let exact_work = node_count + 4;
        reset();
        let items = path_page_items_with_limit(&snapshot, &path, exact_work, &mut || false)
            .expect("the exact endpoint work bound succeeds");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].source.id, from.id);
        assert_eq!(items[0].target.id, to.id);
        assert_eq!(
            PATH_ENDPOINT_NODE_SCAN_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            node_count
        );
        assert_eq!(
            PATH_ENDPOINT_WORK_ITEMS.load(std::sync::atomic::Ordering::Relaxed),
            exact_work
        );

        reset();
        assert!(matches!(
            path_page_items_with_limit(&snapshot, &path, exact_work - 1, &mut || false)
                .expect_err("one endpoint work item above the bound returns no path items"),
            DepgraphServiceError::ResourceExhausted
        ));

        reset();
        assert!(matches!(
            path_page_items_with_limit(&snapshot, &path, exact_work, &mut || {
                PATH_ENDPOINT_NODE_SCAN_VISITS.load(std::sync::atomic::Ordering::Relaxed) >= 3
            })
            .expect_err("cancellation during endpoint scanning returns no path items"),
            DepgraphServiceError::Cancelled
        ));
        assert_eq!(
            PATH_ENDPOINT_NODE_SCAN_VISITS.load(std::sync::atomic::Ordering::Relaxed),
            3
        );
    }

    #[test]
    fn cycle_ordered_construction_is_tightly_bounded_canonical_and_cancellable() {
        let _guard = SERVICE_GRAPH_COUNTER_TEST_LOCK
            .lock()
            .expect("cycle ordering test lock");
        let snapshot = cycle_snapshot(6, 4);
        let generous =
            CyclesRequest::try_new(CycleLevel::File, 10_000).expect("valid generous cycle request");

        reset_cycle_counters();
        let expected = cycles_bounded_with_cancellation(&snapshot, &generous, &mut || false)
            .expect("ordered cycle construction succeeds");
        assert_eq!(expected.len(), 6);
        for (component, cycle) in expected.iter().enumerate() {
            assert_eq!(
                cycle.node_ids,
                [
                    format!("file:{component:02}:00"),
                    format!("file:{component:02}:01"),
                    format!("file:{component:02}:02"),
                    format!("file:{component:02}:03"),
                    format!("file:{component:02}:00"),
                ]
            );
        }
        let edge_visits = CYCLE_EDGE_VISITS.load(std::sync::atomic::Ordering::Relaxed);
        let scan_work = [
            CYCLE_PREPROCESSING_WORK.load(std::sync::atomic::Ordering::Relaxed),
            CYCLE_TRAVERSAL_WORK.load(std::sync::atomic::Ordering::Relaxed),
            CYCLE_FINALIZATION_WORK.load(std::sync::atomic::Ordering::Relaxed),
        ]
        .into_iter()
        .sum::<usize>();
        // Each of the 24 ring edges is visited forward and backward by the
        // component search, which counts against the snapshot-wide budget
        // only, and once while choosing the representative cycle, which also
        // counts toward max_traversal.
        assert_eq!(edge_visits, 24);
        assert_eq!(
            CYCLE_TRAVERSAL_WORK.load(std::sync::atomic::Ordering::Relaxed),
            // 24 nodes finish forward and are assigned backward, 6 component
            // starts, and the 24 * 2 edges of the component search.
            24 * 2 + 24 + 24 + 24 * 2
        );
        let assert_same_cycles = |actual: &[CycleResult]| {
            assert_eq!(actual.len(), expected.len());
            for (actual, expected) in actual.iter().zip(&expected) {
                assert_eq!(actual.level, expected.level);
                assert_eq!(actual.node_ids, expected.node_ids);
            }
        };

        reset_cycle_counters();
        let exact_request = CyclesRequest::try_new(CycleLevel::File, edge_visits)
            .expect("exact cycle edge visit request");
        assert_same_cycles(
            &cycles_bounded_with_cancellation(&snapshot, &exact_request, &mut || false)
                .expect("the exact edge visit bound succeeds"),
        );

        reset_cycle_counters();
        let below_request = CyclesRequest::try_new(CycleLevel::File, edge_visits - 1)
            .expect("one-below cycle edge visit request");
        assert!(matches!(
            cycles_bounded_with_cancellation(&snapshot, &below_request, &mut || false)
                .expect_err("one edge visit above max_traversal returns no cycles"),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::MaxTraversal,
                maximum,
                observed: Some(observed),
            } if maximum == (edge_visits - 1) as u64 && observed == edge_visits as u64
        ));

        reset_cycle_counters();
        assert_same_cycles(
            &cycles_bounded_with_budget(&snapshot, &generous, scan_work, &mut || false)
                .expect("the exact snapshot scan bound succeeds"),
        );
        reset_cycle_counters();
        assert!(matches!(
            cycles_bounded_with_budget(&snapshot, &generous, scan_work - 1, &mut || false)
                .expect_err("one scan work item above the ceiling returns no cycles"),
            DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::PreprocessingWorkItems,
                maximum,
                observed: None,
            } if maximum == (scan_work - 1) as u64
        ));

        for (counter, stage) in [
            (&CYCLE_ADJACENCY_INSERT_VISITS, "adjacency insertion"),
            (&CYCLE_COMPONENT_INSERT_VISITS, "component insertion"),
            (
                &CYCLE_RESULT_MATERIALIZATION_VISITS,
                "result materialization",
            ),
        ] {
            reset_cycle_counters();
            let result = cycles_bounded_with_cancellation(&snapshot, &generous, &mut || {
                counter.load(std::sync::atomic::Ordering::Relaxed) >= 3
            });
            assert!(
                matches!(result, Err(DepgraphServiceError::Cancelled)),
                "stage: {stage}"
            );
            assert_eq!(
                counter.load(std::sync::atomic::Ordering::Relaxed),
                3,
                "stage: {stage}"
            );
        }
    }

    #[test]
    fn issue_562_path_max_traversal_bounds_visited_edges_not_snapshot_size() {
        // 2,000 snapshot edges, far more than the request's traversal limit;
        // the requested path is one hop.
        let snapshot = cycle_snapshot(1_000, 2);
        let one_hop = ExplainPathRequest::try_new(
            "id:file:00:00",
            "id:file:00:01",
            GraphQueryFilter::default(),
            500,
        )
        .expect("one-hop request");
        let (path, traversed) =
            explain_path_bounded(&snapshot, &one_hop, &CancellationToken::new())
                .expect("a one-hop path fits a 500-edge traversal limit");
        assert!(path.path_found);
        assert_eq!(
            path.steps
                .iter()
                .map(|step| step.edge.id.as_str())
                .collect::<Vec<_>>(),
            ["edge:00:00"]
        );
        assert_eq!(traversed, 1);

        // A path that needs more visited edges than the limit still fails
        // closed instead of reporting that no path exists.
        let long_cycle = cycle_snapshot(1, 600);
        let too_long = ExplainPathRequest::try_new(
            "id:file:00:00",
            "id:file:00:599",
            GraphQueryFilter::default(),
            500,
        )
        .expect("long path request");
        // The error names the visited-edge bound, not the snapshot size.
        assert!(matches!(
            explain_path_bounded(&long_cycle, &too_long, &CancellationToken::new()),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::MaxTraversal,
                maximum: 500,
                observed: Some(500),
            })
        ));
    }

    /// Three files where `c` reaches `a` through `b` over runtime edges
    /// observed in `session-1`.
    fn issue_620_impact_snapshot() -> GraphSnapshot {
        let file = |id: &str, path: &str| NodeRecord {
            id: id.to_owned(),
            kind: "file".to_owned(),
            locator: format!("file:{path}"),
            display_name: path.to_owned(),
            properties: json!({"path": path}),
        };
        let edge = |id: &str, source: &str, target: &str| EdgeRecord {
            id: id.to_owned(),
            site_id: None,
            source: source.to_owned(),
            target: target.to_owned(),
            kind: "calls".to_owned(),
            phase: "runtime".to_owned(),
            environment: "host".to_owned(),
            profile_id: "fixture:profile".to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({"op":"all","conditions":[]}),
            generated: false,
        };
        let evidence = |owner_id: &str, path: &str| EvidenceRecord {
            owner_type: "edge".to_owned(),
            owner_id: owner_id.to_owned(),
            ordinal: 0,
            kind: "runtime".to_owned(),
            extractor: "runtime-trace".to_owned(),
            extractor_version: "1.0".to_owned(),
            path: path.to_owned(),
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
            detail: None,
            properties: json!({"session_id": "session-1", "count": 1}),
        };
        let mut snapshot = cycle_snapshot(0, 0);
        snapshot.nodes = vec![
            file("file:a", "src/a.rs"),
            file("file:b", "src/b.rs"),
            file("file:c", "src/c.rs"),
        ];
        snapshot.edges = vec![
            edge("edge:b-a", "file:b", "file:a"),
            edge("edge:c-b", "file:c", "file:b"),
        ];
        snapshot.evidence = vec![
            evidence("edge:b-a", "src/b.rs"),
            evidence("edge:c-b", "src/c.rs"),
        ];
        snapshot
    }

    #[test]
    fn partial_impact_preserves_edge_diagnostics_and_rejects_unknown_limits() -> anyhow::Result<()>
    {
        let _guard = crate::impact::tests::lock_impact_counters();
        let snapshot = issue_620_impact_snapshot();
        let filters = ImpactFilters::new(None, vec![], vec![], 10, 1)?;
        let token = CancellationToken::new();
        let changes = paths_changed_set(["src/a.rs"], || false)?;
        assert!(matches!(
            impact_on_snapshot(&snapshot, "id:file:a", None, &filters, false, &token),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::ImpactEdges,
                ..
            })
        ));
        let single = impact_on_snapshot(&snapshot, "id:file:a", None, &filters, true, &token)?;
        let set = changed_set_impact_on_snapshot(&snapshot, &changes, &filters, true, &token)?;
        assert!(!single.complete);
        assert!(!set.complete);
        assert_eq!(single.impacts.len(), 2);
        assert_eq!(set.impacts.len(), 2);
        assert_eq!(single.diagnostics[0].code, "impact_edge_limit_reached");
        assert_eq!(set.diagnostics[0].code, "impact_edge_limit_reached");
        assert!(matches!(
            check_incomplete_impact(&[], &filters, true),
            Err(DepgraphServiceError::ResourceExhausted)
        ));
        token.cancel();
        assert!(matches!(
            changed_set_impact_on_snapshot(&snapshot, &changes, &filters, true, &token),
            Err(DepgraphServiceError::Cancelled)
        ));
        Ok(())
    }

    /// Issue #620 left `impact` failing on a Rust HIR snapshot of
    /// depgraph-cli itself: its preflight compared each record count with the
    /// 1,000,000 request work budget, and the snapshot has 1,020,958 evidence
    /// records. The edge adjacency and the runtime context index also counted
    /// their snapshot-wide work against that budget. The generated snapshot
    /// below exceeds it in all three; impact returns what it returns for the
    /// same graph without the unrelated records.
    #[test]
    fn issue_620_impact_snapshot_wide_work_does_not_count_against_the_request_work()
    -> DepgraphServiceResult<()> {
        const UNRELATED_EVIDENCE: usize = 1_000_001;
        const UNRELATED_EDGES: usize = 500_000;
        let small = issue_620_impact_snapshot();
        let mut large = small.clone();
        // Records no traversal reaches; empty strings keep the fixture's
        // memory proportional to the record count.
        let unrelated_evidence = EvidenceRecord {
            owner_type: "node".to_owned(),
            owner_id: String::new(),
            ordinal: 0,
            kind: String::new(),
            extractor: String::new(),
            extractor_version: String::new(),
            path: String::new(),
            start_line: 0,
            start_column: 0,
            end_line: 0,
            end_column: 0,
            detail: None,
            properties: serde_json::Value::Null,
        };
        large
            .evidence
            .extend(std::iter::repeat_n(unrelated_evidence, UNRELATED_EVIDENCE));
        let unrelated_edge = EdgeRecord {
            id: String::new(),
            site_id: None,
            source: String::new(),
            target: String::new(),
            kind: String::new(),
            phase: String::new(),
            environment: String::new(),
            profile_id: String::new(),
            resolution_status: String::new(),
            precision: String::new(),
            condition: serde_json::Value::Null,
            generated: false,
        };
        large
            .edges
            .extend(std::iter::repeat_n(unrelated_edge, UNRELATED_EDGES));
        // The removed preflight check, the unfiltered adjacency (one scan and
        // one insertion per edge), and the runtime context index (one scan
        // per evidence record) each exceed the request work budget.
        assert!(large.evidence.len() > MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS);
        assert!(large.edges.len() * 2 > MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS);

        let cancellation = CancellationToken::new();
        let changed_set = GitChangedSet {
            requested_ref: "main".to_owned(),
            resolved_ref: "a".repeat(40),
            merge_base: "a".repeat(40),
            head: "b".repeat(40),
            repository_prefix: String::new(),
            changes: vec![crate::impact::GitChange {
                status: "modified".to_owned(),
                similarity: None,
                old_path: Some("src/a.rs".to_owned()),
                new_path: Some("src/a.rs".to_owned()),
                sources: vec!["committed".to_owned()],
            }],
        };
        let unfiltered = ImpactFilters::new(None, Vec::new(), Vec::new(), 100, 100)
            .map_err(|_| DepgraphServiceError::InvalidInput)?;
        let session = unfiltered
            .clone()
            .with_runtime_filters(Vec::new(), vec!["session-1".to_owned()], Vec::new())
            .map_err(|_| DepgraphServiceError::InvalidInput)?;
        preflight_impact_snapshot(&large, &cancellation)?;
        assert!(large.evidence.len() + large.edges.len() > 1_050_000);
        let explicit = crate::impact_paths_set(&large, ["src/a.rs"], unfiltered.clone())
            .map_err(|source| impact_service_error(source, &cancellation))?;
        assert_eq!(explicit.impacts.len(), 3);
        assert_eq!(explicit.impacts[2].node.id, "file:c");
        assert_eq!(explicit.impacts[2].changed_paths, ["src/a.rs"]);
        for filters in [&unfiltered, &session] {
            for changed in [None, Some(&changed_set)] {
                let expected = impact_on_snapshot(
                    &small,
                    "id:file:a",
                    changed,
                    filters,
                    false,
                    &cancellation,
                )?;
                let actual = impact_on_snapshot(
                    &large,
                    "id:file:a",
                    changed,
                    filters,
                    false,
                    &cancellation,
                )?;
                assert_eq!(
                    expected
                        .impacts
                        .iter()
                        .map(|impact| (impact.node.id.as_str(), impact.depth))
                        .collect::<Vec<_>>(),
                    [("file:a", 0), ("file:b", 1), ("file:c", 2)]
                );
                assert_eq!(
                    serde_json::to_value(&actual).map_err(|_| DepgraphServiceError::Integrity)?,
                    serde_json::to_value(&expected).map_err(|_| DepgraphServiceError::Integrity)?
                );
            }
            let expected = changed_set_impact_on_snapshot(
                &small,
                &changed_set,
                filters,
                false,
                &cancellation,
            )?;
            let actual = changed_set_impact_on_snapshot(
                &large,
                &changed_set,
                filters,
                false,
                &cancellation,
            )?;
            assert_eq!(expected.impacts.len(), 3);
            assert_eq!(
                serde_json::to_value(&actual).map_err(|_| DepgraphServiceError::Integrity)?,
                serde_json::to_value(&expected).map_err(|_| DepgraphServiceError::Integrity)?
            );
        }

        // The preflight visits every node, site, edge, and evidence record
        // once against the fixed snapshot scan ceiling, exactly.
        let scans =
            large.nodes.len() + large.sites.len() + large.edges.len() + large.evidence.len();
        preflight_impact_snapshot_with_budget(&large, scans, &mut || false)?;
        assert!(matches!(
            preflight_impact_snapshot_with_budget(&large, scans - 1, &mut || false),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::PreprocessingWorkItems,
                maximum,
                observed: None,
            }) if maximum == saturating_u64(scans - 1)
        ));
        Ok(())
    }

    #[test]
    fn issue_620_impact_preflight_keeps_the_per_owner_evidence_bound_and_cancellation() {
        let mut snapshot = issue_620_impact_snapshot();
        let first = snapshot.evidence[0].clone();
        snapshot.evidence = (0..MAX_UNRESOLVED_EVIDENCE_PER_SITE)
            .map(|ordinal| EvidenceRecord {
                ordinal: ordinal as i64,
                ..first.clone()
            })
            .collect();
        assert!(
            preflight_impact_snapshot_with_budget(&snapshot, usize::MAX, &mut || false).is_ok()
        );
        snapshot.evidence.push(first);
        assert!(matches!(
            preflight_impact_snapshot_with_budget(&snapshot, usize::MAX, &mut || false),
            Err(DepgraphServiceError::ResourceExhausted)
        ));
        let mut polls = 0;
        assert!(matches!(
            preflight_impact_snapshot_with_budget(&snapshot, usize::MAX, &mut || {
                polls += 1;
                polls > 4
            }),
            Err(DepgraphServiceError::Cancelled)
        ));
    }
}

#[cfg(test)]
mod impact_selection_store_tests {
    use super::*;
    use crate::{
        DepgraphCapabilitySet, DepgraphServiceConfig, DepgraphServiceLimits,
        impact::tests::{edge, lock_impact_counters, node, run_git},
    };
    use depgraph_store::{CoverageRecord, Store};
    use serde_json::json;
    use std::{fs, path::Path};

    fn seed(
        store: &mut Store,
        root: &Path,
        id: &str,
        revision: &str,
        before: bool,
    ) -> anyhow::Result<()> {
        let mut events = vec![
            json!({"event":"node_upsert","node":node("caller","file",Some("app.ts"))}),
            json!({"event":"node_upsert","node":node("suite","file",Some("app.test.ts"))}),
            json!({"event":"edge_upsert","edge":edge("test-app","suite","caller","prod")}),
        ];
        if before {
            events.push(json!({"event":"node_upsert","node":node("old","file",Some("old.ts"))}));
            events
                .push(json!({"event":"edge_upsert","edge":edge("app-old","caller","old","prod")}));
        }
        seed_events(store, root, id, revision, events)
    }

    fn seed_events(
        store: &mut Store,
        root: &Path,
        id: &str,
        revision: &str,
        graph: Vec<serde_json::Value>,
    ) -> anyhow::Result<()> {
        store.start_scan_with_revision(id, root, false, Some(revision))?;
        let mut events = vec![
            json!({"event":"scan_started","root":root,"project_code_executed":false,"safe_mode":true}),
            json!({"event":"profile_declared","profile":{"id":"prod","language":"web","features":[],"environment":{},"properties":{}}}),
        ];
        events.extend(graph);
        let coverage = CoverageRecord {
            profiles: 1,
            completeness: vec!["syntax-complete".into()],
            ..Default::default()
        };
        events.push(json!({"event":"profile_completed","profile_id":"prod","coverage":coverage}));
        events.push(json!({"event":"scan_completed","coverage":coverage}));
        for (i, mut event) in events.into_iter().enumerate() {
            event["seq"] = json!(i + 1);
            event["scan_id"] = json!(id);
            event["adapter"] = json!("fixture");
            event["adapter_version"] = json!("1.0");
            event["protocol_version"] = json!("1.0");
            store.ingest_event(&event)?;
        }
        store.finish_scan(id, "completed", None, true)?;
        Ok(())
    }

    #[test]
    fn python_moves_use_scanned_content_instead_of_the_current_worktree() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let temp = tempfile::tempdir()?;
        // Git 差分は scan の root が正規化済みの root と一致するときだけ使われる。
        let root = temp.path().canonicalize()?.join("repo");
        let path = temp.path().join("cache/store.db");
        fs::create_dir(&root)?;
        run_git(&root, &["init", "--quiet"]);
        let source = "def run():\n    return 1\n";
        fs::write(root.join("old.py"), source)?;
        run_git(&root, &["add", "old.py"]);
        let commit = [
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--no-gpg-sign",
            "--quiet",
            "-m",
            "fixture",
        ];
        run_git(&root, &commit);
        let revision = run_git(&root, &["rev-parse", "HEAD"]);
        let mut store = Store::open(&path)?;
        let mut scan = |id: &str, revision: &str, file: &str, hash: Option<char>| {
            let mut file_node = node(id, "file", Some(file));
            file_node.properties["language"] = json!("python");
            if let Some(hash) = hash {
                file_node.properties["content_hash"] =
                    json!(format!("sha256:{}", hash.to_string().repeat(64)));
            }
            let mut symbol = node(&format!("{id}-run"), "symbol", Some(file));
            symbol.properties = json!({
                "language":"python", "path":file, "symbol_kind":"function",
                "start_line":1, "start_column":1, "end_line":2, "end_column":13,
                "canonical_identity":{"resolver_identity":format!("{file}#run:0")}
            });
            seed_events(
                &mut store,
                &root,
                id,
                revision,
                vec![
                    json!({"event":"node_upsert","node":file_node}),
                    json!({"event":"node_upsert","node":symbol}),
                ],
            )
        };
        let service = DepgraphService::new(DepgraphServiceConfig::new(
            &root,
            &path,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )?);
        let deleted = |base: &str, target: &str| -> anyhow::Result<Vec<String>> {
            let token = CancellationToken::new();
            let result = service.deleted_code_impact_between(
                &mut service.start_snapshot_request_for_scan(base, &token)?,
                &mut service.start_snapshot_request_for_scan(target, &token)?,
                &ImpactFilters::new(None, vec![], vec![], 10, 10)?,
                &token,
            )?;
            Ok(result.deleted_nodes.into_iter().map(|n| n.id).collect())
        };
        let is_exact_rename = || -> anyhow::Result<bool> {
            let changes = crate::read_git_changed_set(&root, &revision)?;
            Ok(changes.changes.iter().any(|change| {
                change.status == "renamed"
                    && change.similarity == Some(100)
                    && change.new_path.as_deref() == Some("new.py")
            }))
        };
        let edit_new = |contents: &str| -> anyhow::Result<()> {
            fs::write(root.join("new.py"), contents)?;
            run_git(&root, &["add", "--all"]);
            Ok(())
        };
        let survived = Vec::<String>::new();
        let removed = ["before", "before-run"];
        let removed_legacy = ["legacy", "legacy-run"];
        scan("before", &revision, "old.py", Some('a'))?;

        // 宣言の名前と位置が同じでも、scan した本体が違えば旧ファイルは削除である。
        fs::remove_file(root.join("old.py"))?;
        edit_new(&source.replace("return 1", "return 2"))?;
        scan("replaced", &revision, "new.py", Some('b'))?;
        assert!(!is_exact_rename()?);
        assert_eq!(deleted("before", "replaced")?, removed);
        // scan 後に同じ内容へ編集しても、固定した比較先の判定は変わらない。
        edit_new(source)?;
        assert!(is_exact_rename()?);
        assert_eq!(deleted("before", "replaced")?, removed);

        // 同じ内容の移動は、scan 後に編集しても元へ戻しても残す。
        scan("moved", &revision, "new.py", Some('a'))?;
        assert_eq!(deleted("before", "moved")?, survived);
        edit_new("VALUE = 'edited'\n")?;
        assert!(!is_exact_rename()?);
        assert_eq!(deleted("before", "moved")?, survived);
        fs::remove_file(root.join("new.py"))?;
        fs::write(root.join("old.py"), source)?;
        run_git(&root, &["add", "--all"]);
        assert!(!is_exact_rename()?);
        assert_eq!(deleted("before", "moved")?, survived);

        // ハッシュのない過去の scan では、未コミットの差分を根拠にしない。
        run_git(&root, &["mv", "old.py", "new.py"]);
        assert!(is_exact_rename()?);
        scan("legacy", &revision, "old.py", None)?;
        scan("legacy-moved", &revision, "new.py", None)?;
        assert_eq!(deleted("legacy", "legacy-moved")?, removed_legacy);

        // コミット間の R100 は、ハッシュのない scan を補う。
        run_git(&root, &commit);
        let moved = run_git(&root, &["rev-parse", "HEAD"]);
        scan("legacy-committed", &moved, "new.py", None)?;
        assert_eq!(deleted("legacy", "legacy-committed")?, survived);
        edit_new("VALUE = 'edited'\n")?;
        assert_eq!(deleted("legacy", "legacy-committed")?, survived);
        // コミットは R100 でも、scan した内容が違えば移動とはみなさない。
        scan("committed-then-edited", &moved, "new.py", Some('c'))?;
        assert_eq!(deleted("before", "committed-then-edited")?, removed);
        assert_eq!(deleted("legacy", "committed-then-edited")?, survived);
        Ok(())
    }

    #[test]
    fn named_base_scan_and_current_share_one_store() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        let path = temp.path().join("cache/store.db");
        fs::create_dir(&root)?;
        run_git(&root, &["init", "--quiet"]);
        fs::write(root.join("app.ts"), "export const a = 1;")?;
        run_git(&root, &["add", "app.ts"]);
        run_git(
            &root,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
        );
        let revision = run_git(&root, &["rev-parse", "HEAD"]);
        let mut store = Store::open(&path)?;
        seed(&mut store, &root, "before", &revision, true)?;
        let snapshot = store.current_snapshot_id()?.expect("promoted base");
        store.create_snapshot_name("base", &snapshot)?;
        seed(&mut store, &root, "after", &revision, false)?;
        drop(store);
        let service = DepgraphService::new(DepgraphServiceConfig::new(
            &root,
            &path,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )?);
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 3, 2)?;
        let mut named = service.start_snapshot_request("base")?;
        let mut scan = service.start_snapshot_request_for_scan("before", &token)?;
        let mut current = service.start_snapshot_request("current")?;
        let _guard = lock_impact_counters();
        let explicit = service.deleted_code_impact(&mut named, ["old.ts"], &filters, &token)?;
        assert_eq!(explicit.impacts.len(), 2);
        assert_eq!(explicit.impacts[0].node.id, "caller");
        assert_eq!(explicit.impacts[1].node.id, "suite");
        let compared =
            service.deleted_code_impact_between(&mut scan, &mut current, &filters, &token)?;
        assert_eq!(compared.base_scan_id, "before");
        assert_eq!(compared.target_scan_id.as_deref(), Some("after"));
        assert_eq!(compared.deleted_nodes, explicit.deleted_nodes);
        assert_eq!(compared.impacts.len(), 2);
        assert_eq!(compared.impacts[1].still_present_in_target, Some(true));
        assert_eq!(
            compared.impacts[1].dependency_path,
            explicit.impacts[1].dependency_path
        );
        let selector = ImpactRequest::try_new("file:app.ts", None, filters.clone())?;
        let selected = service.affected_tests(&mut current, &selector, &token)?;
        assert_eq!(selected.scan_id, "after");
        assert_eq!(selected.file_paths, ["app.test.ts"]);
        assert_eq!(selected.tests.len(), 1);
        assert_eq!(selected.tests[0].depth, 1);
        let direct =
            service.affected_tests_paths_set(&mut current, ["app.test.ts"], &filters, &token)?;
        assert_eq!(direct.tests.len(), 1);
        assert_eq!(direct.tests[0].depth, 0);
        fs::write(root.join("app.ts"), "export const a = 2;")?;
        let request = ChangedSetImpactRequest::try_new("HEAD", filters.clone())?;
        let git = service.affected_tests_changed_set(&mut current, &request, &token)?;
        assert_eq!(git.file_paths, selected.file_paths);
        assert_eq!(git.tests.len(), 1);
        assert_eq!(git.tests[0].reached_from, ["app.ts"]);
        let tight = ImpactFilters::new(None, vec![], vec![], 2, 1)?;
        assert!(matches!(
            service.deleted_code_impact_between(&mut named, &mut current, &tight, &token),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::ImpactEdges,
                ..
            })
        ));
        token.cancel();
        assert!(matches!(
            service.affected_tests(&mut current, &selector, &token),
            Err(DepgraphServiceError::Cancelled)
        ));
        Ok(())
    }
}
