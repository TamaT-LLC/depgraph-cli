//! Answering graph queries from the part of a completed snapshot they read.
//!
//! Each function here returns what the query would get from the whole
//! snapshot. Work limits are the one thing a part cannot show, because they
//! count the records of the whole snapshot. A snapshot that could reach one is
//! therefore read as a whole.
//!
//! A part does not notice a damaged record that the query never reads, for
//! which reading the whole snapshot fails.

use std::{collections::BTreeSet, sync::Arc};

use depgraph_store::{
    EdgeAxes, EdgeEndpoints, EdgeIndex, EdgeReach, GraphSize, GraphSnapshot, NodeRecord,
    QueryGraphSource, ScanRecord, Store, is_declaration,
};

use crate::{
    CancellationToken,
    affected_tests::add_test_records,
    health::HOTSPOT_SUBJECT_KINDS,
    impact::{
        ChangedNodeMapping, GitChangedSet, ImpactFilters, changed_node_ids_cancellable,
        indexed_paths, map_changed_set_cancellable, node_paths,
    },
    query::{
        CycleResult, GraphQueryFilter, InteractiveQuerySummary, UnresolvedResult, filter_allows,
        load_selector_candidates, resolve_selector_among, unresolved_summary_of_listed,
    },
    service::{
        DepgraphResourceLimit, DepgraphServiceError, DepgraphServiceResult, SnapshotReadRequest,
    },
    service_graph::{
        CyclesRequest, DependenciesRequest, ExplainPathRequest, ImpactRequest,
        MAX_UNRESOLVED_EVIDENCE_PER_SITE, MAX_UNRESOLVED_TARGETS_PER_SITE, UnresolvedRequest,
        cycles_of_topology, explain_path_bounded, load_pinned_snapshot,
        unresolved_bounded_with_budget,
    },
    service_limits::{
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        MAX_HOTSPOT_PREPROCESSING_WORK_ITEMS, MAX_UNRESOLVED_CORRELATION_REASONS,
        MAX_UNRESOLVED_PHASES,
    },
};

/// Runs `read` on the pinned snapshot, or returns `None` when the snapshot can
/// only be read as a whole.
pub(crate) fn read_part<T>(
    request: &mut SnapshotReadRequest,
    cancellation: &CancellationToken,
    read: impl FnOnce(&QueryGraphSource<'_>) -> anyhow::Result<Option<T>>,
) -> DepgraphServiceResult<Option<T>> {
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    if request.snapshot_id().is_attempt() {
        return Ok(None);
    }
    let snapshot_id = request.snapshot_id().as_str().to_owned();
    let cancellation_check = cancellation.clone();
    let part = request.store().interruptible_read(
        move || cancellation_check.is_cancelled(),
        |store| read_part_of(store, &snapshot_id, read),
    );
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    part.map_err(DepgraphServiceError::store_operation)
}

/// As [`read_part`], in a transaction that is open already.
pub(crate) fn read_part_of<T>(
    store: &Store,
    snapshot_id: &str,
    read: impl FnOnce(&QueryGraphSource<'_>) -> anyhow::Result<Option<T>>,
) -> anyhow::Result<Option<T>> {
    #[cfg(test)]
    if !tests::may_read_part() {
        return Ok(None);
    }
    let Some(source) = store.query_graph_source(snapshot_id)? else {
        return Ok(None);
    };
    let part = read(&source)?;
    #[cfg(test)]
    tests::count_part(part.is_some());
    Ok(part)
}

/// Whether no work limit of an edge query can apply to the whole snapshot.
/// `part` is what the query reads of it. Only `impact` also limits the evidence
/// of records outside its result.
fn stays_within_limits(whole: &GraphSize, part: &GraphSnapshot) -> bool {
    // A selector visits every node once and each candidate up to three times;
    // the endpoints of the found edges are visited twice more.
    let selector_work = whole.nodes + 3 * part.nodes.len();
    selector_work < MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS
        && whole.edges < MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS
        && is_within_scan_limit(whole, part)
}

fn is_within_scan_limit(whole: &GraphSize, part: &GraphSnapshot) -> bool {
    largest_scan_work(whole, part.profiles.len()) < MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS
}

/// Whether `impact` accepts the evidence of every record of the whole snapshot.
fn accepts_impact_evidence(whole: &GraphSize) -> bool {
    whole.evidence_per_owner <= MAX_UNRESOLVED_EVIDENCE_PER_SITE
}

/// At least what a scan of the whole snapshot counts. It visits each record
/// once, and each site and edge again for every map or correlation that holds
/// it.
fn largest_scan_work(whole: &GraphSize, profiles: usize) -> usize {
    whole.nodes + 6 * whole.sites + 8 * whole.edges + whole.evidence + profiles
}

/// The ID of the node that `selector` names. The query itself reports a
/// selector that names none or several.
fn selected_node_id(candidates: &[NodeRecord], selector: &str) -> Option<String> {
    resolve_selector_among(
        candidates,
        selector,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || false,
    )
    .ok()
    .map(|node| node.id)
}

/// A part of a snapshot, and how many records the whole of it has.
struct Part {
    graph: GraphSnapshot,
    whole: GraphSize,
    /// The edges of the whole, if the query visits any.
    index: Option<EdgeIndex>,
}

impl Part {
    fn within_limits(
        graph: GraphSnapshot,
        whole: GraphSize,
        index: Option<EdgeIndex>,
    ) -> Option<Self> {
        stays_within_limits(&whole, &graph).then_some(Self {
            graph,
            whole,
            index,
        })
    }

    /// Adds what selecting tests by the impact from the nodes `roots` reads.
    /// `mappings` are those of a changed set.
    fn add_test_records(
        &mut self,
        source: &QueryGraphSource<'_>,
        roots: &[String],
        mappings: &[ChangedNodeMapping],
        cancellation: &CancellationToken,
    ) -> anyhow::Result<()> {
        let (graph, index) = (&mut self.graph, self.index.as_ref());
        add_test_records(source, index, graph, roots, mappings, cancellation)
    }
}

/// The graph with only `nodes`, for a query that visits no edge, such as one
/// with a selector that names none of them or several.
fn read_nodes(
    source: &QueryGraphSource<'_>,
    nodes: Vec<NodeRecord>,
) -> anyhow::Result<Option<Part>> {
    let graph = source.graph_of_nodes(nodes)?;
    Ok(Part::within_limits(graph, source.size()?, None))
}

/// The edges of the snapshot, or `None` when they are too many for a query.
fn read_edge_index(source: &QueryGraphSource<'_>) -> anyhow::Result<Option<EdgeIndex>> {
    (source.edge_count()? < MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS)
        .then(|| source.edge_index())
        .transpose()
}

/// The graph of `nodes` and of the edges that `reach` describes and `follows`
/// accepts, from the nodes `roots`.
fn read_reachable(
    source: &QueryGraphSource<'_>,
    nodes: Vec<NodeRecord>,
    roots: &[String],
    reach: EdgeReach<'_>,
    follows: impl Fn(&EdgeAxes) -> bool,
) -> anyhow::Result<Option<Part>> {
    if roots.is_empty() {
        return read_nodes(source, nodes);
    }
    let Some(index) = read_edge_index(source)? else {
        return Ok(None);
    };
    let edges = index.reachable(roots.iter().map(String::as_str), reach, follows);
    let mut graph = source.graph_of_edges(nodes, &index, &edges)?;
    let whole = source.add_edge_details(&mut graph, &index, &edges)?;
    Ok(Part::within_limits(graph, whole, Some(index)))
}

fn or_whole_snapshot(
    part: Option<GraphSnapshot>,
    request: &mut SnapshotReadRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Arc<GraphSnapshot>> {
    match part {
        Some(part) => Ok(Arc::new(part)),
        None => load_pinned_snapshot(request, cancellation),
    }
}

/// The graph that an export of only nodes and edges reads.
pub(crate) fn load_exported_graph(
    request: &mut SnapshotReadRequest,
    filter: &GraphQueryFilter,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Arc<GraphSnapshot>> {
    let graph = if filter.needs_runtime_context() {
        None
    } else {
        read_part(request, cancellation, |source| {
            source.nodes_and_edges().map(Some)
        })?
    };
    or_whole_snapshot(graph, request, cancellation)
}

/// The graph that `deps` and `dependents` read.
pub(crate) fn load_dependency_graph(
    request: &mut SnapshotReadRequest,
    query: &DependenciesRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Arc<GraphSnapshot>> {
    let filter = query.filter();
    let part = if query.rollup().is_some() || filter.needs_runtime_context() {
        None
    } else {
        read_part(request, cancellation, |source| {
            let candidates = load_selector_candidates(source, query.selector())?;
            let root = selected_node_id(&candidates, query.selector());
            read_reachable(
                source,
                candidates,
                root.as_slice(),
                EdgeReach {
                    reverse: query.direction().is_incoming(),
                    depth: (!query.transitive()).then_some(1),
                    // One more edge shows that the query exceeds its limit.
                    limit: Some(query.max_traversal() + 1),
                    ..EdgeReach::default()
                },
                |axes| {
                    query.edge_kind_filter().allows(&axes.kind)
                        && filter.allows_phase_and_profile(&axes.phase, &axes.profile_id)
                },
            )
        })?
    };
    or_whole_snapshot(part.map(|part| part.graph), request, cancellation)
}

/// The graph that `why` reads.
pub(crate) fn load_path_graph(
    request: &mut SnapshotReadRequest,
    query: &ExplainPathRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Arc<GraphSnapshot>> {
    let filter: &GraphQueryFilter = query.filter();
    let part = if filter.needs_runtime_context() {
        None
    } else {
        read_part(request, cancellation, |source| {
            let mut candidates = load_selector_candidates(source, query.from())?;
            let from = selected_node_id(&candidates, query.from());
            let targets = load_selector_candidates(source, query.to())?;
            let to = selected_node_id(&targets, query.to());
            candidates.extend(targets);
            candidates.sort_by(|left, right| left.id.cmp(&right.id));
            candidates.dedup_by(|left, right| left.id == right.id);
            let Some((from, to)) = from.zip(to) else {
                return read_nodes(source, candidates);
            };
            let Some(index) = read_edge_index(source)? else {
                return Ok(None);
            };
            let reach = EdgeReach {
                until: Some(&to),
                limit: Some(query.max_traversal() + 1),
                ..EdgeReach::default()
            };
            let edges = index.reachable([from.as_str()], reach, |axes| {
                filter.allows_phase_and_profile(&axes.phase, &axes.profile_id)
            });
            let mut graph = source.graph_of_edges(candidates, &index, &edges)?;
            // Only the edges of the found path need their evidence.
            let path_edges = explain_path_bounded(&graph, query, cancellation)
                .map(|(path, _)| path.steps)
                .unwrap_or_default()
                .iter()
                .filter_map(|step| index.edge_number(&step.edge.id))
                .collect::<Vec<_>>();
            let whole = source.add_edge_details(&mut graph, &index, &path_edges)?;
            Ok(Part::within_limits(graph, whole, Some(index)))
        })?
    };
    or_whole_snapshot(part.map(|part| part.graph), request, cancellation)
}

/// The graph that `impact` of a selector reads, and with `with_tests` also
/// what selecting tests by it reads. `None` when it takes the whole snapshot.
pub(crate) fn load_impact_graph(
    request: &mut SnapshotReadRequest,
    query: &ImpactRequest,
    with_tests: bool,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<GraphSnapshot>> {
    if query.changed_since().is_some() || query.filters().needs_runtime_context() {
        return Ok(None);
    }
    read_part(request, cancellation, |source| {
        let candidates = load_selector_candidates(source, query.selector())?;
        let root = selected_node_id(&candidates, query.selector());
        let part = read_impact(
            source,
            candidates,
            root.as_slice(),
            query.filters(),
            limited_impact_reach(query.filters()),
        )?;
        let Some(mut part) = part else {
            return Ok(None);
        };
        if with_tests {
            part.add_test_records(source, root.as_slice(), &[], cancellation)?;
        }
        Ok(Some(part.graph))
    })
}

/// The part that an impact query visits from its first nodes `roots`.
fn read_impact(
    source: &QueryGraphSource<'_>,
    nodes: Vec<NodeRecord>,
    roots: &[String],
    filters: &ImpactFilters,
    reach: EdgeReach<'_>,
) -> anyhow::Result<Option<Part>> {
    let part = read_reachable(source, nodes, roots, reach, follows_impact(filters))?;
    Ok(part.filter(|part| accepts_impact_evidence(&part.whole)))
}

/// Every edge that an impact query with `filters` can visit.
fn impact_reach(filters: &ImpactFilters) -> EdgeReach<'static> {
    EdgeReach {
        reverse: true,
        depth: filters.depth,
        ..EdgeReach::default()
    }
}

/// The edges until an impact query with `filters` exceeds its limit.
fn limited_impact_reach(filters: &ImpactFilters) -> EdgeReach<'static> {
    EdgeReach {
        // The conditions of an edge are not in the index.
        limit: filters.conditions.is_empty().then(|| filters.max_edges + 1),
        ..impact_reach(filters)
    }
}

fn follows_impact(filters: &ImpactFilters) -> impl Fn(&EdgeAxes) -> bool + use<> {
    let mut filters = filters.clone();
    filters.sort_edge_kinds();
    move |axes| filters.allows_edge_axes(&axes.kind, &axes.phase, &axes.profile_id)
}

/// The graph that the impact of a changed set reads, and what its changes map
/// to.
pub(crate) struct ChangedSetGraph {
    pub(crate) graph: GraphSnapshot,
    pub(crate) changed_set: GitChangedSet,
    pub(crate) mappings: Vec<ChangedNodeMapping>,
}

/// The graph for the changed set that `read_changes` finds for the scan, and
/// with `with_tests` also what selecting tests by its impact reads. `None` when
/// it takes the whole snapshot.
pub(crate) fn load_changed_set_graph(
    request: &mut SnapshotReadRequest,
    read_changes: &dyn Fn(&ScanRecord) -> DepgraphServiceResult<GitChangedSet>,
    filters: &ImpactFilters,
    with_tests: bool,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<ChangedSetGraph>> {
    if filters.needs_runtime_context() {
        return Ok(None);
    }
    read_part(request, cancellation, |source| {
        // Checked before the changes and the nodes are read, because the whole
        // snapshot takes both once more.
        if source.node_count()? >= MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS
            || source.edge_count()? >= MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS
        {
            return Ok(None);
        }
        let changed_set = match read_changes(&source.scan()?) {
            Ok(changed_set) => changed_set,
            // The limits of the snapshot come before this error.
            Err(error) => {
                let part = read_nodes(source, Vec::new())?;
                let part = part.filter(|part| accepts_impact_evidence(&part.whole));
                return Ok(part.map(|_| Err(error)));
            }
        };
        let Some((mappings, ids)) = read_mappings(source, &changed_set, cancellation)? else {
            return Ok(None);
        };
        let nodes = source.nodes_by_id(ids.iter().map(String::as_str))?;
        // The search starts at no more nodes than it may visit.
        let roots = nodes
            .iter()
            .take(filters.max_nodes)
            .map(|node| node.id.clone())
            .collect::<Vec<_>>();
        let reach = EdgeReach {
            // Every edge between two found nodes can attribute one to a change.
            finish_nodes: true,
            ..limited_impact_reach(filters)
        };
        let Some(mut part) = read_impact(source, nodes, &roots, filters, reach)? else {
            return Ok(None);
        };
        if with_tests {
            part.add_test_records(source, &roots, &mappings, cancellation)?;
        }
        Ok(Some(Ok(ChangedSetGraph {
            graph: part.graph,
            changed_set,
            mappings,
        })))
    })?
    .transpose()
}

/// The graph that the impact of the deleted paths `changes` reads, and what these
/// map to. `None` when it takes the whole snapshot.
pub(crate) fn load_deleted_paths_graph(
    request: &mut SnapshotReadRequest,
    changes: &GitChangedSet,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<(GraphSnapshot, Vec<ChangedNodeMapping>)>> {
    if filters.needs_runtime_context() {
        return Ok(None);
    }
    read_part(request, cancellation, |source| {
        let Some((mappings, ids)) = read_mappings(source, changes, cancellation)? else {
            return Ok(None);
        };
        let nodes = source.nodes_by_id(ids.iter().map(String::as_str))?;
        let roots = ids.into_iter().collect::<Vec<_>>();
        // The query searches from one node after the other, and which limit it
        // exceeds first depends on that order. So this search has no limit.
        let part = read_impact(source, nodes, &roots, filters, impact_reach(filters))?;
        Ok(part.map(|part| (part.graph, mappings)))
    })
}

/// The graphs that the impact of what `target` lacks of `base` reads. `None`
/// when it takes the whole snapshots.
pub(crate) fn load_compared_graphs(
    base: &mut SnapshotReadRequest,
    target: &mut SnapshotReadRequest,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<(GraphSnapshot, GraphSnapshot)>> {
    if filters.needs_runtime_context() {
        return Ok(None);
    }
    let read_ids = |source: &QueryGraphSource<'_>| source.all_node_ids().map(Some);
    let Some(base_ids) = read_part(base, cancellation, read_ids)? else {
        return Ok(None);
    };
    let Some(target_ids) = read_part(target, cancellation, read_ids)? else {
        return Ok(None);
    };
    // Some of these turn out to be renamed or to differ only in their profile.
    let (removed, added) = split_ids(base_ids, target_ids);
    let base = read_part(base, cancellation, |source| {
        read_removed(source, &removed, filters)
    })?;
    let Some(base) = base else {
        return Ok(None);
    };
    let target = read_part(target, cancellation, |source| {
        // Only a removed node is looked for in the target.
        let graph = if removed.is_empty() {
            source.graph_of_nodes(Vec::new())?
        } else {
            source.graph_of_declarations(source.all_nodes()?, &added)?
        };
        Ok(is_within_scan_limit(&source.size()?, &graph).then_some(graph))
    })?;
    Ok(target.map(|target| (base, target)))
}

/// The graph that decides the impact of the nodes `removed` and whether these
/// were renamed: every node and the edges for it, or no record when nothing was
/// removed. `None` when a limit could apply to the whole snapshot.
fn read_removed(
    source: &QueryGraphSource<'_>,
    removed: &[String],
    filters: &ImpactFilters,
) -> anyhow::Result<Option<GraphSnapshot>> {
    let (graph, whole) = if removed.is_empty() {
        (source.graph_of_nodes(Vec::new())?, source.size()?)
    } else {
        let index = source.edge_index()?;
        let ids = || removed.iter().map(String::as_str);
        let declaring = EdgeReach {
            reverse: true,
            depth: Some(1),
            ..EdgeReach::default()
        };
        let mut edges = index.reachable(ids(), impact_reach(filters), follows_impact(filters));
        edges.extend(index.reachable(ids(), declaring, |axes| is_declaration(&axes.kind)));
        let mut graph = source.graph_of_edges(source.all_nodes()?, &index, &edges)?;
        let whole = source.add_edge_details(&mut graph, &index, &edges)?;
        (graph, whole)
    };
    // Comparing two snapshots resolves no selector, so only the limits of a scan
    // and of the evidence apply, unlike in `stays_within_limits`.
    let is_within_limits = is_within_scan_limit(&whole, &graph) && accepts_impact_evidence(&whole);
    Ok(is_within_limits.then_some(graph))
}

/// The IDs that only `base` has, and those that only `target` has, sorted.
fn split_ids(base: Vec<String>, target: Vec<String>) -> (Vec<String>, Vec<String>) {
    let [base, target] = [base, target].map(BTreeSet::from_iter);
    let only_in = |ids: &BTreeSet<String>, others| ids.difference(others).cloned().collect();
    (only_in(&base, &target), only_in(&target, &base))
}

/// What the changes map to, and the IDs of these nodes. `None` when that exceeds
/// a limit, which the query itself reports.
fn read_mappings(
    source: &QueryGraphSource<'_>,
    changed_set: &GitChangedSet,
    cancellation: &CancellationToken,
) -> anyhow::Result<Option<(Vec<ChangedNodeMapping>, BTreeSet<String>)>> {
    let mut is_cancelled = || cancellation.is_cancelled();
    let paths = indexed_paths(changed_set, || Ok(()))?;
    let named = source.graph_of_paths(&paths, |properties| {
        node_paths(properties).any(|path| paths.contains(path))
    })?;
    let mappings = map_changed_set_cancellable(&named, changed_set, &mut is_cancelled);
    Ok(mappings.ok().and_then(|mappings| {
        let ids = changed_node_ids_cancellable(&mappings, &mut is_cancelled).ok()?;
        Some((mappings, ids))
    }))
}

/// The records that decide the hotspots of a snapshot.
pub(crate) struct LoadedHotspotRecords {
    pub(crate) scan_id: String,
    /// The nodes of the [`HOTSPOT_SUBJECT_KINDS`].
    pub(crate) subjects: Vec<NodeRecord>,
    pub(crate) other_nodes: usize,
    /// By their IDs, because the order decides how much work the edges count.
    pub(crate) edges: EdgeEndpoints,
}

/// `None` when it takes the whole snapshot.
pub(crate) fn load_hotspot_records(
    request: &mut SnapshotReadRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<LoadedHotspotRecords>> {
    read_part(request, cancellation, |source| {
        let nodes = source.node_count()?;
        if nodes >= MAX_HOTSPOT_PREPROCESSING_WORK_ITEMS
            || source.edge_count()? >= MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS
        {
            return Ok(None);
        }
        let subjects = source.nodes_of_kinds(&HOTSPOT_SUBJECT_KINDS)?;
        Ok(Some(LoadedHotspotRecords {
            scan_id: source.scan_id().to_owned(),
            other_nodes: nodes - subjects.len(),
            subjects,
            edges: source.edge_endpoints_by_id()?,
        }))
    })
}

pub(crate) struct FoundCycles {
    pub(crate) scan_id: String,
    pub(crate) cycles: Vec<CycleResult>,
    /// The nodes the cycles name, by ID.
    pub(crate) nodes: Vec<NodeRecord>,
}

/// Unless the snapshot scan limit was hit, which a part reaches later than the
/// whole snapshot.
fn unless_scan_limit<T>(result: DepgraphServiceResult<T>) -> Option<DepgraphServiceResult<T>> {
    match &result {
        Err(DepgraphServiceError::ResourceLimitExceeded { limit, .. })
            if *limit == DepgraphResourceLimit::PreprocessingWorkItems =>
        {
            None
        }
        _ => Some(result),
    }
}

/// The cycles that `cycles` lists. `None` when it takes the whole snapshot.
pub(crate) fn cycles_from_part(
    request: &mut SnapshotReadRequest,
    query: &CyclesRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<FoundCycles>> {
    let kind = query.level().node_kind();
    read_part(request, cancellation, |source| {
        let ids = source.node_ids(kind)?;
        let other_nodes = source.node_count()? - ids.len();
        let endpoints = source.edge_endpoints()?;
        let Some(cycles) = unless_scan_limit(cycles_of_topology(
            ids.iter().map(|id| (id.as_str(), kind)),
            endpoints.iter().map(|(source, target, _)| (source, target)),
            query,
            MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS.saturating_sub(other_nodes),
            &mut || cancellation.is_cancelled(),
        )) else {
            return Ok(None);
        };
        let cycles = match cycles {
            Ok(cycles) => cycles,
            Err(error) => return Ok(Some(Err(error))),
        };
        let mut named = cycles
            .iter()
            .flat_map(|cycle| cycle.node_ids.iter().map(String::as_str))
            .collect::<Vec<_>>();
        named.sort_unstable();
        named.dedup();
        let nodes = source.nodes_by_id(named)?;
        Ok(Some(Ok(FoundCycles {
            scan_id: source.scan_id().to_owned(),
            cycles,
            nodes,
        })))
    })?
    .transpose()
}

/// Whether the edges have so many phases that one site could have too many.
fn may_exceed_unresolved_phases(index: &EdgeIndex) -> bool {
    let phases = index
        .axes()
        .iter()
        .map(|axes| axes.phase.as_str())
        .collect::<BTreeSet<_>>();
    phases.len() > MAX_UNRESOLVED_PHASES
}

/// The scan and the sites that `unresolved` lists. `None` when it takes the
/// whole snapshot.
pub(crate) fn unresolved_from_part(
    request: &mut SnapshotReadRequest,
    query: &UnresolvedRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<(String, Vec<UnresolvedResult>)>> {
    read_part(request, cancellation, |source| {
        let index = source.edge_index()?;
        if may_exceed_unresolved_phases(&index) {
            return Ok(None);
        }
        let (graph, whole) = source.graph_of_sites(&index, "unresolved", |site| {
            filter_allows(query.kinds(), &site.kind)
        })?;
        let items = unresolved_of_part(&graph, &whole, 0, query, cancellation);
        Ok(items.map(|items| items.map(|items| (source.scan_id().to_owned(), items))))
    })?
    .transpose()
}

/// The unresolved sites of `graph`, a part of a snapshot of the size `whole`,
/// where listing the others takes `other_steps` beside visiting them. `None`
/// when a limit could apply to the whole snapshot.
fn unresolved_of_part(
    graph: &GraphSnapshot,
    whole: &GraphSize,
    other_steps: usize,
    query: &UnresolvedRequest,
    cancellation: &CancellationToken,
) -> Option<DepgraphServiceResult<Vec<UnresolvedResult>>> {
    if whole.evidence_per_owner > MAX_UNRESOLVED_EVIDENCE_PER_SITE {
        return None;
    }
    // Every site is visited once itself, once in its correlation, and has at
    // most one correlation of its own.
    let skipped = 3 * (whole.sites - graph.sites.len())
        + (whole.edges - graph.edges.len())
        + (whole.evidence - graph.evidence.len())
        + other_steps;
    unless_scan_limit(unresolved_bounded_with_budget(
        graph,
        query,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS.saturating_sub(skipped),
        &mut || cancellation.is_cancelled(),
    ))
}

#[derive(Clone, Debug)]
pub(crate) struct FoundUnresolvedPage {
    pub(crate) scan_id: String,
    pub(crate) offset: usize,
    pub(crate) total: usize,
    pub(crate) items: Vec<UnresolvedResult>,
    /// Of every site that the listing has.
    pub(crate) summary: InteractiveQuerySummary,
}

/// The page of [`UnresolvedRequest::page_items`] sites after the first
/// `offset`. `None` when it takes the whole snapshot, or when a limit is
/// reached.
pub(crate) fn unresolved_page_from_part(
    request: &mut SnapshotReadRequest,
    query: &UnresolvedRequest,
    offset: usize,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<FoundUnresolvedPage>> {
    read_part(request, cancellation, |source| {
        let index = source.edge_index()?;
        if may_exceed_unresolved_phases(&index) {
            return Ok(None);
        }
        let Some(sites) = source.listed_sites(&index, "unresolved", |kind| {
            filter_allows(query.kinds(), kind)
        })?
        else {
            return Ok(None);
        };
        let total = sites.len();
        let page_items = query.page_items().unwrap_or(usize::MAX);
        if page_items.min(total) > query.max_traversal()
            || (sites.iter()).any(|site| site.targets > MAX_UNRESOLVED_TARGETS_PER_SITE)
        {
            return Ok(None);
        }
        let offset = offset.min(total);
        let page = &sites[offset..total.min(offset.saturating_add(page_items))];
        let (graph, whole) = source.graph_of_listed_sites(&index, page)?;
        // Listing every site also copies the coverage of its phases and the
        // reasons of its correlation, and orders it.
        let steps_per_site = graph
            .profile_matrix
            .entries
            .iter()
            .map(|entry| entry.phase_coverage.len())
            .max()
            .unwrap_or(0)
            + MAX_UNRESOLVED_CORRELATION_REASONS
            + 2;
        let other_steps = steps_per_site * (total - page.len());
        let items = unresolved_of_part(&graph, &whole, other_steps, query, cancellation);
        Ok(items.map(|items| {
            items.map(|items| FoundUnresolvedPage {
                scan_id: source.scan_id().to_owned(),
                offset,
                total,
                items,
                summary: unresolved_summary_of_listed(&sites),
            })
        }))
    })?
    .transpose()
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
        path::{Path, PathBuf},
    };

    use depgraph_store::{SnapshotPair, graph_record_count};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        AffectedTest, Config, HealthHotspotsRequest, TestImpact, TestMatchReason,
        config::CONFIG_FILE,
        health::{DEFAULT_HOTSPOT_WEIGHTS, hotspot::HotspotEdges},
        impact::GitChange,
        policy::{PolicyConfig, PolicyRuleKind, PolicySelectorField, PolicySelectorKind},
        property_testing::{Choices, check},
        query::CycleLevel,
        random_graph::{PROFILES, number_events, random_graph},
        select_affected_tests,
        service::{
            DepgraphCapabilitySet, DepgraphService, DepgraphServiceConfig, DepgraphServiceLimits,
            SnapshotLocator,
        },
        service_artifacts::{
            GraphExportFormat, GraphExportRequest, PolicyEvaluateRequest, SnapshotDiffFilters,
            SnapshotDiffRequest,
        },
        service_graph::{DependencyDirection, changed_set_impact},
    };

    thread_local! {
        static READ_WHOLE_SNAPSHOTS: Cell<bool> = const { Cell::new(false) };
        static PARTS_READ: Cell<usize> = const { Cell::new(0) };
        static NEEDED_WHOLE: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn may_read_part() -> bool {
        !READ_WHOLE_SNAPSHOTS.get()
    }

    pub(super) fn count_part(is_read: bool) {
        PARTS_READ.set(PARTS_READ.get() + usize::from(is_read));
        NEEDED_WHOLE.set(NEEDED_WHOLE.get() || !is_read);
    }

    /// A selector of every form, for names that exist once, repeatedly, or not.
    fn random_selector(random: &mut Choices) -> String {
        let node = random.below(48);
        let path = format!("src/{node}.ts");
        let name = format!("name{node}");
        let kind = *random.pick(&["file", "symbol", "type", "package_instance"]);
        match random.below(12) {
            0 | 1 => path,
            2 => name,
            3 | 4 => format!("id:{kind}:{node}"),
            5 => format!("file:{path}"),
            6 => format!("path:{path}"),
            7 => format!("route:{path}"),
            8 => format!("package:{name}{}", random.pick(&["", "@1", "@2"])),
            9 => format!("symbol:{name}"),
            10 => format!("type:{name}"),
            _ => format!("{}:resolver {name}", random.pick(&["symbol", "type"])),
        }
    }

    /// How often a kind of query was answered.
    #[derive(Debug, Default)]
    struct Answers {
        results: usize,
        errors: usize,
        /// Those that came from a part of the snapshot.
        from_part: usize,
    }

    /// [`random_graph`] with tests, packages, and evidence in several files.
    fn random_graph_with_tests(random: &mut Choices) -> Vec<Value> {
        let mut events = random_graph(random);
        let language = *random.pick(&["web", "rust", "python", "python"]);
        let mut paths = paths_of(language).iter();
        for event in &mut events {
            for record in ["site", "edge"] {
                let evidence = event[record]["evidence"].as_array_mut();
                for evidence in evidence.into_iter().flatten() {
                    evidence["path"] = json!(random_path(random));
                }
            }
            if event["event"] == "edge_upsert" && random.chance(15) {
                event["edge"]["environment"] = json!("test");
            }
            if event["event"] != "node_upsert" {
                continue;
            }
            let node = &mut event["node"];
            if node["kind"] == "symbol" && random.chance(40) {
                node["kind"] = json!("build_unit");
                node["properties"]["path"] = json!(null);
                node["properties"]["variant"] = json!("xtest");
            }
            if language == "rust" {
                node["properties"]["language"] = json!("rust");
                if node["kind"] == "package_instance" {
                    node["properties"]["ecosystem"] = json!("cargo");
                    node["properties"]["name"] = json!("app");
                    node["properties"]["manifest_path"] =
                        json!(random.pick(&["Cargo.toml", "tools/app/Cargo.toml"]));
                } else if random.chance(20) {
                    // The locator of the node `package_instance:6`.
                    node["properties"]["package_locator"] = json!("src/6.ts");
                }
            }
            if language != "web" && matches!(node["kind"].as_str(), Some("file" | "symbol")) {
                let path = paths.next();
                let path = path.unwrap_or_else(|| random.pick(paths_of(language)));
                node["properties"]["path"] = json!(path);
                node["properties"]["symbol_kind"] =
                    json!(random.pick(&["function", "function", "class", "variable"]));
                if random.chance(50) {
                    node["display_name"] = json!("test_name");
                }
            } else if node["kind"] == "file" && random.chance(50) {
                node["properties"]["path"] = json!(random_path(random));
            }
            if node["kind"] == "external_system" && random.chance(50) {
                let version = node["id"].as_str().expect("a node has an ID");
                node["locator"] = json!(format!("package://npm:vitest@{version}"));
            }
            if random.chance(50) {
                node["properties"]["package_id"] =
                    json!(random.pick(&["package_instance:6", "file:0", "missing",]));
            }
            if random.chance(20) {
                node["properties"]["canonical_identity"]["source_path"] =
                    json!(random_path(random));
            }
        }
        let (mut completed, mut skipped) = (Vec::new(), 0);
        for path in paths_of(language) {
            if random.chance(80) {
                let is_skipped = random.chance(20);
                skipped += usize::from(is_skipped);
                completed.push(file_completed(path, is_skipped));
            }
        }
        let end = events
            .iter()
            .position(|event| event["event"] == "profile_completed")
            .expect("the profiles are completed");
        for event in &mut events[end..] {
            event["coverage"]["files_discovered"] = json!(completed.len());
            event["coverage"]["files_analyzed"] = json!(completed.len() - skipped);
            event["coverage"]["files_skipped"] = json!(skipped);
        }
        events.splice(end..end, completed);
        number_events(&mut events, "web");
        events
    }

    /// `events` after an edit of the repository: some nodes have another ID, and
    /// some records another content.
    fn edited(events: &[Value], random: &mut Choices) -> Vec<Value> {
        let mut events = events.to_vec();
        let ids = events
            .iter()
            .filter_map(|event| event["node"]["id"].as_str())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let renames = ids
            .into_iter()
            .filter(|_| random.chance(15))
            .collect::<BTreeSet<_>>();
        let rename = |id: &mut Value| {
            if let Some(old) = id.as_str().filter(|id| renames.contains(*id)) {
                *id = json!(format!("{old}:renamed"));
            }
        };
        for event in &mut events {
            if event["event"] == "node_upsert" {
                rename(&mut event["node"]["id"]);
                if random.chance(10) {
                    event["node"]["properties"]["content_hash"] = random_hash(random);
                }
            }
            for record in ["site", "edge"] {
                if event[record]["id"].is_null() {
                    continue;
                }
                rename(&mut event[record]["source"]);
                if record == "edge" {
                    rename(&mut event[record]["target"]);
                } else if let Some(targets) = event[record]["target_ids"].as_array_mut() {
                    targets.iter_mut().for_each(&rename);
                }
                if random.chance(10) {
                    event[record]["evidence"][0]["start_line"] = json!(1);
                    event[record]["evidence"][0]["path"] = json!(random_path(random));
                }
                if record == "edge" && random.chance(10) {
                    event[record]["generated"] = json!(true);
                }
            }
        }
        events
    }

    fn random_hash(random: &mut Choices) -> Value {
        json!(format!("sha256:{:064}", random.below(4)))
    }

    /// [`random_graph_with_tests`] with what tells that a node was renamed.
    fn random_graph_with_renames(random: &mut Choices) -> Vec<Value> {
        let mut events = random_graph_with_tests(random);
        for event in &mut events {
            if event["event"] != "node_upsert" {
                continue;
            }
            let properties = &mut event["node"]["properties"];
            properties["package_id"] = json!(random.pick(&["one", "other"]));
            properties["content_hash"] = random_hash(random);
            if random.chance(50) {
                properties["language"] = json!(random.pick(&["web", "typescript", "python"]));
            }
            if random.chance(30) {
                properties["exported"] = json!(true);
            }
            if random.chance(30) {
                properties["canonical_identity"]["identity_kind"] =
                    json!(random.pick(&["local", "anonymous"]));
            }
        }
        events
    }

    fn file_completed(path: &str, skipped: bool) -> Value {
        json!({"event":"file_completed","path":path,"discovered_sites":0,"emitted_sites":0,
            "skipped_sites":0,"skipped":skipped,"reason":skipped.then_some("unread")})
    }

    fn paths_of(language: &str) -> &'static [&'static str] {
        match language {
            "python" => &PYTHON_PATHS,
            "rust" => &RUST_PATHS,
            _ => &[],
        }
    }

    /// Files of packages in and below the directories of others.
    const RUST_PATHS: [&str; 8] = [
        "Cargo.toml",
        "src/lib.rs",
        "tests/smoke.rs",
        "tools/Cargo.toml",
        "tools/tests/smoke.rs",
        "tools/app/Cargo.toml",
        "tools/app/src/lib.rs",
        "tools/app/tests/smoke.rs",
    ];

    /// Files in and outside the scope of each `conftest.py`.
    const PYTHON_PATHS: [&str; 10] = [
        "conftest.py",
        "app/conftest.py",
        "app/tests/conftest.py",
        "app/tests/test_app.py",
        "app/tests/helpers.py",
        "app/tests/unit/__init__.py",
        "app/tests/unit/checks.py",
        "app/models.py",
        "tests/other_test.py",
        "tests/stubs.pyi",
    ];

    fn random_changed_path(random: &mut Choices) -> String {
        if random.chance(70) {
            let language = *random.pick(&["python", "rust"]);
            random.pick(paths_of(language)).to_string()
        } else {
            random_path(random)
        }
    }

    fn random_path(random: &mut Choices) -> String {
        let file = random.below(12);
        // A quote is escaped in the stored properties.
        if file == 0 {
            return "src/\"0\".ts".to_owned();
        }
        format!("src/{file}{}", random.pick(&[".ts", "_test.go"]))
    }

    fn random_changes(random: &mut Choices) -> GitChangedSet {
        let changes = (0..random.below(5))
            .map(|_| {
                let status = *random.pick(&["modified", "added", "deleted", "renamed"]);
                let path = if random.chance(5) {
                    "../outside.ts".to_owned()
                } else {
                    random_changed_path(random)
                };
                GitChange {
                    status: status.to_owned(),
                    similarity: None,
                    old_path: (status != "added").then(|| random_changed_path(random)),
                    new_path: (status != "deleted").then_some(path),
                    sources: vec![random.pick(&["committed", "worktree"]).to_string()],
                }
            })
            .collect();
        GitChangedSet {
            requested_ref: "main".to_owned(),
            resolved_ref: "base".to_owned(),
            merge_base: "base".to_owned(),
            head: "head".to_owned(),
            repository_prefix: String::new(),
            changes,
        }
    }

    /// Answers `ask` from a part and from the whole of the snapshot.
    fn assert_same_answer<T: std::fmt::Debug>(
        answers: &RefCell<BTreeMap<&'static str, Answers>>,
        query: &'static str,
        name: &str,
        ask: impl Fn() -> DepgraphServiceResult<T>,
    ) {
        PARTS_READ.set(0);
        NEEDED_WHOLE.set(false);
        READ_WHOLE_SNAPSHOTS.set(false);
        let from_part = ask();
        let is_from_part = PARTS_READ.get() > 0 && !NEEDED_WHOLE.get();
        READ_WHOLE_SNAPSHOTS.set(true);
        let from_whole = ask();
        assert_eq!(
            format!("{from_part:?}"),
            format!("{from_whole:?}"),
            "{query} {name}"
        );
        let mut answers = answers.borrow_mut();
        let answers = answers.entry(query).or_default();
        *match from_whole {
            Ok(_) => &mut answers.results,
            Err(_) => &mut answers.errors,
        } += 1;
        answers.from_part += usize::from(is_from_part);
    }

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(ToString::to_string).collect()
    }

    /// A configuration with a rule of this kind for all symbols.
    fn config_with_rule(kind: Option<PolicyRuleKind>) -> anyhow::Result<Config> {
        let mut policy: PolicyConfig =
            serde_json::from_str(include_str!("../tests/fixtures/policy-v1.golden.json"))?;
        policy.suppressions.clear();
        policy.rules.drain(..1);
        match kind {
            Some(kind) => {
                let rule = &mut policy.rules[0];
                rule.kind = kind;
                rule.target.kind = PolicySelectorKind::Symbol;
                rule.target.field = PolicySelectorField::Locator;
                rule.source = rule.target.clone();
                rule.threshold = None;
            }
            None => policy.rules.clear(),
        }
        Ok(Config {
            policy,
            ..Config::default()
        })
    }

    fn assert_same_record_count(store: &Store) -> anyhow::Result<()> {
        let ids = ["before", "after"].map(|scan| store.snapshot_id_for_source("scan", scan));
        let [before, after] = ids.map(|id| id.map(|id| id.expect("a completed scan")));
        let (before, after) = (before?, after?);
        READ_WHOLE_SNAPSHOTS.set(false);
        let count = read_part_of(store, &before, |from| {
            read_part_of(store, &after, |to| {
                SnapshotPair::new(from, to)?.record_count().map(Some)
            })
        })?;
        let whole = |id| {
            anyhow::Ok(graph_record_count(
                &*store.load_completed_snapshot_shared(id)?,
            ))
        };
        assert_eq!(count, Some(whole(&before)? + whole(&after)?));
        Ok(())
    }

    /// A database with the completed scans `scans`.
    fn store_scans(directory: &Path, scans: &[(&str, Vec<Value>)]) -> anyhow::Result<PathBuf> {
        let path = directory.join("graph.db");
        let mut store = Store::open(&path)?;
        for (id, events) in scans {
            let mut events = events.clone();
            for event in &mut events {
                event["scan_id"] = json!(id);
            }
            store.start_scan(id, directory, false)?;
            store.ingest_events(&events.iter().collect::<Vec<_>>())?;
            store.finish_scan(id, "completed", None, true)?;
        }
        Ok(path)
    }

    fn service_of(directory: &Path, database: &Path) -> anyhow::Result<DepgraphService> {
        Ok(DepgraphService::new(DepgraphServiceConfig::new(
            directory,
            database,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )?))
    }

    #[test]
    fn a_scan_of_the_whole_snapshot_stays_within_its_estimate() {
        let compared = Cell::new(0);
        check("largest-scan-work", 12, |random| {
            let directory = tempfile::tempdir()?;
            let mut store = Store::open(directory.path().join("graph.db"))?;
            store.start_scan("scan", directory.path(), false)?;
            store.ingest_events(&random_graph(random).iter().collect::<Vec<_>>())?;
            let snapshot = store.load_snapshot("scan")?;
            let size = GraphSize {
                nodes: snapshot.nodes.len(),
                sites: snapshot.sites.len(),
                edges: snapshot.edges.len(),
                evidence: snapshot.evidence.len(),
                evidence_per_owner: 0,
            };
            let estimate = largest_scan_work(&size, snapshot.profiles.len());
            // An edge with too much evidence ends the scan with an error.
            if let Ok(counted) = crate::query::path_step_scan_work(&snapshot) {
                anyhow::ensure!(counted <= estimate, "{counted} exceeds {estimate}");
                compared.set(compared.get() + 1);
            }
            Ok(())
        });
        assert!(compared.get() > 3, "{} graphs compared", compared.get());
    }

    #[test]
    fn a_part_answers_queries_like_the_whole_snapshot() {
        let (hotspot_pages, unresolved_pages) = (Cell::new(0), Cell::new(0));
        let answers = RefCell::default();
        let (selections, removals, conftests) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let runner_imports = Cell::new(0);
        check("partial-snapshot", 12, |random| {
            let directory = tempfile::tempdir()?;
            let events = if random.chance(30) {
                random_graph(random)
            } else {
                random_graph_with_tests(random)
            };
            let database = store_scans(directory.path(), &[("scan", events)])?;
            let service = service_of(directory.path(), &database)?;
            let token = CancellationToken::new();
            let snapshot = || service.start_snapshot_request_for_scan("scan", &token);
            for direction in [DependencyDirection::Outgoing, DependencyDirection::Incoming]
                .into_iter()
                .cycle()
                .take(60)
            {
                let (from, to) = (random_selector(random), random_selector(random));
                let phases = random.subset(&["build", "semantic", "static"], 20);
                let profiles = random.subset(&PROFILES, 10);
                let filter = GraphQueryFilter::new(
                    owned(&phases),
                    owned(&profiles),
                    Vec::new(),
                    Vec::new(),
                )?;
                let limit = *random.pick(&[1_000, 50, 3]);
                let name = format!("{from} {to} {filter:?} {limit}");

                let dependencies = DependenciesRequest::try_new(
                    from.clone(),
                    direction,
                    random.chance(50),
                    filter.clone(),
                    limit,
                )?;
                assert_same_answer(&answers, "dependencies", &name, || {
                    service.dependencies(&mut snapshot()?, &dependencies, &token)
                });
                let path = ExplainPathRequest::try_new(from.clone(), to, filter, limit)?;
                assert_same_answer(&answers, "why", &name, || {
                    service.explain_path(&mut snapshot()?, &path, &token)
                });
                let conditions = random.subset(&["os=linux"], 30);
                let filters = ImpactFilters::new(
                    *random.pick(&[None, Some(1), Some(2)]),
                    owned(&profiles),
                    owned(&conditions),
                    limit,
                    limit,
                )?
                .with_runtime_filters(owned(&phases), Vec::new(), Vec::new())?
                .with_edge_kind_filters(
                    owned(&random.subset(&["imports", "calls", "contains"], 20)),
                    owned(&random.subset(&["declares", "contains"], 20)),
                )?;
                let name = format!("{from} {filters:?}");
                let allow_partial = random.chance(50);
                let impact = ImpactRequest::try_new(from, None, filters.clone())?
                    .with_allow_partial(allow_partial);
                assert_same_answer(&answers, "impact", &name, || {
                    service.impact(&mut snapshot()?, &impact, &token)
                });
                // These build the most graphs, so fewer are asked.
                if random.chance(50) {
                    continue;
                }
                assert_same_answer(&answers, "affected tests", &name, || {
                    service.affected_tests(&mut snapshot()?, &impact, &token)
                });
                let filters = ImpactFilters {
                    max_nodes: *random.pick(&[1_000, 20, 5]),
                    max_edges: *random.pick(&[1_000, 20, 3]),
                    ..filters
                };
                let changes = random_changes(random);
                let name = format!("{changes:?} {filters:?}");
                let can_read_changes = random.chance(90);
                let impact_of_changes = |with_tests| {
                    let read_changes = |_: &ScanRecord| {
                        can_read_changes
                            .then(|| changes.clone())
                            .ok_or(DepgraphServiceError::SnapshotWorktreeMismatch)
                    };
                    changed_set_impact(
                        &mut snapshot()?,
                        &read_changes,
                        &filters,
                        allow_partial,
                        with_tests,
                        &token,
                    )
                };
                assert_same_answer(&answers, "impact of changes", &name, || {
                    impact_of_changes(false).map(|(_, result)| result)
                });
                assert_same_answer(&answers, "tests affected by changes", &name, || {
                    let (graph, result) = impact_of_changes(true)?;
                    let select = |graph: &GraphSnapshot| {
                        select_affected_tests(
                            graph,
                            TestImpact::ChangedSet(result.impact()),
                            &token,
                        )
                    };
                    let tests = select(&graph)?;
                    let mut without_contained = GraphSnapshot::clone(&graph);
                    without_contained
                        .edges
                        .retain(|edge| edge.kind != "contains");
                    let is_unit_removed = select(&without_contained)? != tests;
                    selections.set(selections.get() + usize::from(!tests.tests.is_empty()));
                    removals.set(removals.get() + usize::from(is_unit_removed));
                    let is_conftest =
                        |test: &AffectedTest| test.match_reason == TestMatchReason::Conftest;
                    let through_conftest = tests.tests.iter().any(is_conftest);
                    conftests.set(conftests.get() + usize::from(through_conftest));
                    let imports_runner = |test: &AffectedTest| {
                        test.match_reason == TestMatchReason::TestRunnerImport
                    };
                    let by_runner_import = tests.tests.iter().any(imports_runner);
                    runner_imports.set(runner_imports.get() + usize::from(by_runner_import));
                    Ok(tests)
                });
            }
            READ_WHOLE_SNAPSHOTS.set(false);
            let part = load_hotspot_records(&mut snapshot()?, &token)?.expect("a plain scan");
            let whole = load_pinned_snapshot(&mut snapshot()?, &token)?;
            // The order of the edges decides how much work they count.
            anyhow::ensure!(
                part.edges.endpoints().eq(whole.endpoints()),
                "the hotspots read other edges"
            );
            for kinds in [vec![], vec!["file".to_owned()]] {
                let name = format!("{kinds:?}");
                let hotspots =
                    HealthHotspotsRequest::try_new(8, Vec::new(), DEFAULT_HOTSPOT_WEIGHTS)?
                        .with_result_filter(Vec::new(), kinds)?;
                assert_same_answer(&answers, "hotspots", &name, || {
                    service.health_hotspots(&mut snapshot()?, &hotspots, &token)
                });
                let all = service.health_hotspots(&mut snapshot()?, &hotspots, &token)?;
                let (offset, items) = (random.below(6), random.below(4));
                let page = service.health_hotspots_page(
                    &mut snapshot()?,
                    &hotspots,
                    offset..offset + items,
                    &token,
                )?;
                let expected = all.findings().iter().skip(offset).take(items);
                anyhow::ensure!(
                    page.window().items.iter().eq(expected)
                        && page.window().total == all.findings().len()
                        && page.collection_digest() == all.collection_digest(),
                    "the page {offset} {items} has other hotspots"
                );
                let is_inner = offset > 0 && !page.window().items.is_empty();
                hotspot_pages.set(hotspot_pages.get() + usize::from(is_inner));
            }
            for limit in [1, 30, 1_000] {
                for level in [CycleLevel::File, CycleLevel::Symbol, CycleLevel::Package] {
                    let cycles = CyclesRequest::try_new(level, limit)?;
                    let name = format!("{level:?} {limit}");
                    assert_same_answer(&answers, "cycles", &name, || {
                        service.cycles(&mut snapshot()?, &cycles, &token)
                    });
                }
                for kinds in [vec![], vec!["import".to_owned()]] {
                    let unresolved = UnresolvedRequest::try_new(kinds, limit)?;
                    assert_same_answer(&answers, "unresolved", &limit.to_string(), || {
                        service.unresolved(&mut snapshot()?, &unresolved, &token)
                    });
                    let page = unresolved.with_page_items(random.below(20) + 1)?;
                    let offset = random.below(40);
                    let name = format!("{limit} {offset} {page:?}");
                    assert_same_answer(&answers, "unresolved page", &name, || {
                        let page =
                            service.unresolved_page(&mut snapshot()?, &page, offset, &token)?;
                        let is_inner = offset > 0 && !page.window().items.is_empty();
                        unresolved_pages.set(unresolved_pages.get() + usize::from(is_inner));
                        Ok(page)
                    });
                }
            }
            Ok(())
        });
        assert!(selections.get() > 20, "{} with tests", selections.get());
        assert!(conftests.get() > 5, "{} by a conftest", conftests.get());
        assert!(
            runner_imports.get() > 5,
            "{} by a runner import",
            runner_imports.get()
        );
        assert!(removals.get() > 0, "{} without a unit", removals.get());
        for pages in [&hotspot_pages, &unresolved_pages] {
            assert!(pages.get() > 10, "{} later pages with items", pages.get());
        }
        let answers = answers.into_inner();
        assert_eq!(answers.len(), 10);
        for (query, found) in answers {
            let asked = found.results + found.errors;
            assert!(
                found.results > 20 && found.from_part * 2 > asked,
                "{query}: {found:?}"
            );
        }
    }

    #[test]
    fn parts_compare_snapshots_like_the_whole_ones() {
        let answers = RefCell::default();
        let renames = Cell::new(0);
        check("compared-snapshots", 12, |random| {
            let directory = tempfile::tempdir()?;
            let before = random_graph_with_renames(random);
            let after = edited(&before, random);
            let database = store_scans(directory.path(), &[("before", before), ("after", after)])?;
            let service = service_of(directory.path(), &database)?;
            let token = CancellationToken::new();
            assert_same_record_count(&Store::open_read_only(&database)?)?;
            let snapshot = |id| service.start_snapshot_request_for_scan(id, &token);
            let ids = [("before", "after"), ("after", "before"), ("after", "after")];
            for (from, to) in ids {
                let name = format!("{from} {to}");
                let locators = [from, to].map(|id| {
                    let snapshot = snapshot(id).expect("a completed scan");
                    SnapshotLocator::parse(snapshot.snapshot_id().as_str()).expect("an ID")
                });
                let [first, second] = locators;
                let filters = SnapshotDiffFilters::default();
                let diff = SnapshotDiffRequest::new(first.clone(), second.clone(), filters);
                assert_same_answer(&answers, "diff", &name, || {
                    let result = service.snapshot_diff(&diff, &token)?;
                    let found = result.renames.len() + result.rename_candidates.len();
                    renames.set(renames.get() + found);
                    Ok(result)
                });
                for selector in [None, Some(random_selector(random))] {
                    let sizes = [random.below(100) + 1, random.below(400) + 1];
                    let name = format!("{from} {selector:?} {sizes:?}");
                    let filter = GraphQueryFilter::new(
                        owned(&random.subset(&["build", "semantic", "static"], 20)),
                        owned(&random.subset(&PROFILES, 20)),
                        Vec::new(),
                        Vec::new(),
                    )?;
                    let format = *random.pick(&[
                        GraphExportFormat::Json,
                        GraphExportFormat::Dot,
                        GraphExportFormat::Mermaid,
                        GraphExportFormat::Graphml,
                    ]);
                    let export = GraphExportRequest::try_new(
                        first.clone(),
                        format,
                        selector,
                        filter,
                        sizes[0],
                        sizes[1],
                    )?;
                    assert_same_answer(&answers, "export", &name, || {
                        service.graph_export(&export, &token)
                    });
                }
                for rule in [
                    None,
                    Some(PolicyRuleKind::PublicApiChange),
                    Some(PolicyRuleKind::Cycle),
                ] {
                    let name = format!("{name} {rule:?}");
                    let config = toml::to_string(&config_with_rule(rule)?)?;
                    std::fs::write(directory.path().join(CONFIG_FILE), config)?;
                    let policy = PolicyEvaluateRequest::new(first.clone(), second.clone());
                    assert_same_answer(&answers, "policy", &name, || {
                        service.policy_evaluate(&policy, &token)
                    });
                }
                for _ in 0..8 {
                    let filters = ImpactFilters::new(
                        *random.pick(&[None, Some(1), Some(2)]),
                        owned(&random.subset(&PROFILES, 20)),
                        owned(&random.subset(&["os=linux"], 30)),
                        *random.pick(&[1_000, 20, 5]),
                        *random.pick(&[1_000, 20, 3]),
                    )?
                    .with_edge_kind_filters(
                        owned(&random.subset(&["imports", "calls", "contains"], 20)),
                        owned(&random.subset(&["declares", "contains"], 20)),
                    )?;
                    let name = format!("{name} {filters:?}");
                    assert_same_answer(&answers, "deleted impact", &name, || {
                        service.deleted_code_impact_between(
                            &mut snapshot(from)?,
                            &mut snapshot(to)?,
                            &filters,
                            &token,
                        )
                    });
                    let paths = (0..random.below(4))
                        .map(|_| random_path(random))
                        .collect::<Vec<_>>();
                    assert_same_answer(&answers, "impact of deleted paths", &name, || {
                        service.deleted_code_impact(&mut snapshot(from)?, &paths, &filters, &token)
                    });
                }
            }
            Ok(())
        });
        assert!(renames.get() > 20, "{} renames", renames.get());
        let answers = answers.into_inner();
        assert_eq!(answers.len(), 5);
        for (query, found) in answers {
            assert!(
                found.results > 20 && found.from_part > 20,
                "{query}: {found:?}"
            );
        }
    }

    /// A completed scan of `paths` with these other nodes and edges. The file
    /// `unread` was not read. An edge is its kind, its source, and its target.
    fn store_files(
        directory: &Path,
        paths: &[&str],
        unread: &str,
        nodes: &[(&str, &str, Value)],
        edges: &[(&str, &str, &str)],
    ) -> anyhow::Result<DepgraphService> {
        let mut events = vec![json!({"event":"profile_declared","profile":{
            "id":"base","language":"any","target":"any","features":[],
            "environment":{},"properties":{}}})];
        let files = paths
            .iter()
            .map(|path| (*path, "file", json!({"path":path})));
        for (id, kind, properties) in files.chain(nodes.iter().cloned()) {
            events.push(json!({"event":"node_upsert","node":{
                "id":id,"kind":kind,"locator":id,"display_name":id,"properties":properties}}));
        }
        for (kind, source, target) in edges {
            events.push(json!({"event":"edge_upsert","edge":{
                "id":format!("{source} {kind} {target}"),"site_id":null,
                "source":source,"target":target,"kind":kind,"phase":"static",
                "environment":"any","profile_id":"base","resolution_status":"resolved",
                "precision":"exact","condition":{"op":"all","conditions":[]},
                "generated":false,"evidence":[{"kind":"source","extractor":"test",
                    "extractor_version":"1","path":paths[0],"start_line":1,"start_column":1,
                    "end_line":1,"end_column":2,"properties":{}}]}}));
        }
        events.extend(
            paths
                .iter()
                .map(|path| file_completed(path, *path == unread)),
        );
        let coverage = json!({"profiles":1,"files_discovered":paths.len(),
            "files_analyzed":paths.len() - 1,"files_skipped":1,"dependency_sites":0,
            "resolved":0,"candidates":0,"external":0,"unresolved":0,
            "unsupported_syntax":0,"project_code_executed":false,
            "completeness":[],"reasons":["files-skipped"]});
        events.extend([
            json!({"event":"profile_completed","profile_id":"base","coverage":coverage}),
            json!({"event":"scan_completed","coverage":coverage}),
        ]);
        number_events(&mut events, "test");
        service_of(directory, &store_scans(directory, &[("scan", events)])?)
    }

    #[test]
    fn a_part_holds_the_cargo_packages_around_a_test() -> anyhow::Result<()> {
        let package =
            |manifest: &str| json!({"ecosystem":"cargo","name":"app","manifest_path":manifest});
        let directory = tempfile::tempdir()?;
        let service = store_files(
            directory.path(),
            &RUST_PATHS,
            "tools/Cargo.toml",
            &[
                ("root", "package_instance", package("Cargo.toml")),
                ("app", "package_instance", package("tools/app/Cargo.toml")),
                ("unit", "build_unit", json!({"language":"rust"})),
            ],
            &[
                ("contains", "app", "unit"),
                ("contains", "unit", "tools/app/tests/smoke.rs"),
                (
                    "imports",
                    "tools/app/tests/smoke.rs",
                    "tools/app/src/lib.rs",
                ),
            ],
        )?;
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, Vec::new(), Vec::new(), 100, 100)?
            .with_edge_kind_filters(vec!["imports".to_owned()], Vec::new())?;
        let selector = "tools/app/src/lib.rs".to_owned();
        let request = ImpactRequest::try_new(selector, None, filters.clone())?;
        let mut snapshot = service.start_snapshot_request_for_scan("scan", &token)?;
        let part = load_impact_graph(&mut snapshot, &request, true, &token)?.expect("a plain scan");
        // A new file has no node to start from.
        let read_changes =
            |_: &ScanRecord| crate::impact::paths_changed_set(["tools/app/tests/new.rs"], || false);
        let changed = load_changed_set_graph(&mut snapshot, &read_changes, &filters, true, &token)?;
        let changed = changed.expect("a plain scan").graph;
        let packages = changed.nodes.iter().map(|node| node.id.as_str());
        assert_eq!(packages.collect::<Vec<_>>(), ["app", "root"]);
        assert_eq!(changed.file_coverage, part.file_coverage);
        let nodes = part.nodes.iter().map(|node| node.id.as_str());
        assert_eq!(
            nodes.collect::<Vec<_>>(),
            [
                "app",
                "root",
                "tools/app/src/lib.rs",
                "tools/app/tests/smoke.rs",
                "unit"
            ]
        );
        assert_eq!(part.edges.len(), 3);
        let skipped = part.file_coverage.iter().filter(|file| file.skipped);
        let skipped = skipped.map(|file| file.path.as_str()).collect::<Vec<_>>();
        assert_eq!(skipped, ["tools/Cargo.toml"]);
        Ok(())
    }

    #[test]
    fn a_part_holds_the_tests_that_a_conftest_applies_to() -> anyhow::Result<()> {
        let checks = "app/tests/unit/checks.py";
        let test = json!({"path":checks,"language":"python","symbol_kind":"function"});
        let directory = tempfile::tempdir()?;
        let service = store_files(
            directory.path(),
            &PYTHON_PATHS,
            "app/tests/helpers.py",
            &[("test_it", "symbol", test)],
            &[("imports", "app/tests/conftest.py", "app/models.py")],
        )?;
        let token = CancellationToken::new();
        let tests_affected_by = |selector: &str| -> anyhow::Result<Vec<String>> {
            PARTS_READ.set(0);
            READ_WHOLE_SNAPSHOTS.set(false);
            let filters = ImpactFilters::new(None, Vec::new(), Vec::new(), 100, 100)?;
            let request = ImpactRequest::try_new(selector.to_owned(), None, filters)?;
            let mut snapshot = service.start_snapshot_request_for_scan("scan", &token)?;
            let answer = service.affected_tests(&mut snapshot, &request, &token)?;
            assert_eq!(PARTS_READ.get(), 1, "{selector}");
            Ok(answer.file_paths)
        };
        let app = [
            "app/tests/helpers.py",
            "app/tests/test_app.py",
            "app/tests/unit/checks.py",
        ];
        assert_eq!(tests_affected_by("app/models.py")?, app);
        assert_eq!(tests_affected_by("app/tests/conftest.py")?, app);
        assert_eq!(
            tests_affected_by("conftest.py")?,
            [&app[..], &["tests/other_test.py"]].concat()
        );
        // A file that only helps tests cannot be run.
        let helper = "app/tests/unit/__init__.py";
        assert_eq!(tests_affected_by(helper)?, [helper]);
        assert_eq!(tests_affected_by(&format!("id:{checks}"))?, [checks]);
        Ok(())
    }
}
