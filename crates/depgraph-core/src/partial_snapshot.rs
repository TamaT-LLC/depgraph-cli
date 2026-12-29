//! Answering graph queries from the part of a completed snapshot they read.
//!
//! Each function here returns what the query would get from the whole
//! snapshot. Work limits are the one thing a part cannot show, because they
//! count the records of the whole snapshot. A snapshot that could reach one is
//! therefore read as a whole.
//!
//! A part does not notice a damaged record that the query never reads, for
//! which reading the whole snapshot fails.

use std::sync::Arc;

use depgraph_store::{
    DetailOwners, EdgeAxes, EdgeIndex, EdgeReach, GraphSize, GraphSnapshot, NodeRecord,
    QueryGraphSource,
};

use crate::{
    CancellationToken,
    query::{
        CycleResult, GraphQueryFilter, UnresolvedResult, filter_allows, load_selector_candidates,
        resolve_selector_among,
    },
    service::{
        DepgraphResourceLimit, DepgraphServiceError, DepgraphServiceResult, SnapshotReadRequest,
    },
    service_graph::{
        CyclesRequest, DependenciesRequest, ExplainPathRequest, ImpactRequest,
        MAX_UNRESOLVED_EVIDENCE_PER_SITE, UnresolvedRequest, cycles_of_topology,
        explain_path_bounded, load_pinned_snapshot, unresolved_bounded_with_budget,
    },
    service_limits::{
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        MAX_UNRESOLVED_PHASES,
    },
};

/// Runs `read` on the pinned snapshot, or returns `None` when the snapshot can
/// only be read as a whole.
fn read_part<T>(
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
    #[cfg(test)]
    if !tests::may_read_part() {
        return Ok(None);
    }
    let snapshot_id = request.snapshot_id().as_str().to_owned();
    let cancellation_check = cancellation.clone();
    let part = request.store().interruptible_read(
        move || cancellation_check.is_cancelled(),
        |store| match store.query_graph_source(&snapshot_id)? {
            Some(source) => read(&source),
            None => Ok(None),
        },
    );
    #[cfg(test)]
    tests::count_part(matches!(part, Ok(Some(_))));
    if cancellation.is_cancelled() {
        return Err(DepgraphServiceError::Cancelled);
    }
    part.map_err(DepgraphServiceError::store_operation)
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
        && largest_scan_work(whole, part.profiles.len()) < MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS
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
}

impl Part {
    fn within_limits(graph: GraphSnapshot, whole: GraphSize) -> Option<Self> {
        stays_within_limits(&whole, &graph).then_some(Self { graph, whole })
    }
}

/// The graph in which a selector names no node, or several of `candidates`.
fn read_candidates(
    source: &QueryGraphSource<'_>,
    candidates: Vec<NodeRecord>,
) -> anyhow::Result<Option<Part>> {
    let graph = source.graph_of_nodes(candidates)?;
    Ok(Part::within_limits(graph, source.size()?))
}

/// The edges of the snapshot, or `None` when they are too many for a query.
fn read_edge_index(source: &QueryGraphSource<'_>) -> anyhow::Result<Option<EdgeIndex>> {
    (source.edge_count()? < MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS)
        .then(|| source.edge_index())
        .transpose()
}

/// The graph of the edges that `reach` describes and `follows` accepts, from
/// the node that `selector` names.
fn read_reachable(
    source: &QueryGraphSource<'_>,
    selector: &str,
    reach: EdgeReach<'_>,
    follows: impl Fn(&EdgeAxes) -> bool,
) -> anyhow::Result<Option<Part>> {
    let candidates = load_selector_candidates(source, selector)?;
    let Some(root) = selected_node_id(&candidates, selector) else {
        return read_candidates(source, candidates);
    };
    let Some(index) = read_edge_index(source)? else {
        return Ok(None);
    };
    let edges = index.reachable(&root, reach, follows);
    let mut graph = source.graph_of_edges(candidates, &index, &edges)?;
    let whole = source.add_details(&mut graph, &index, DetailOwners::Edges(&edges))?;
    Ok(Part::within_limits(graph, whole))
}

fn or_whole_snapshot(
    part: Option<Part>,
    request: &mut SnapshotReadRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Arc<GraphSnapshot>> {
    match part {
        Some(part) => Ok(Arc::new(part.graph)),
        None => load_pinned_snapshot(request, cancellation),
    }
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
            read_reachable(
                source,
                query.selector(),
                EdgeReach {
                    reverse: query.direction().is_incoming(),
                    depth: (!query.transitive()).then_some(1),
                    until: None,
                    // One more edge shows that the query exceeds its limit.
                    limit: Some(query.max_traversal() + 1),
                },
                |axes| {
                    query.edge_kind_filter().allows(&axes.kind)
                        && filter.allows_phase_and_profile(&axes.phase, &axes.profile_id)
                },
            )
        })?
    };
    or_whole_snapshot(part, request, cancellation)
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
                return read_candidates(source, candidates);
            };
            let Some(index) = read_edge_index(source)? else {
                return Ok(None);
            };
            let reach = EdgeReach {
                until: Some(&to),
                limit: Some(query.max_traversal() + 1),
                ..EdgeReach::default()
            };
            let edges = index.reachable(&from, reach, |axes| {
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
            let whole = source.add_details(&mut graph, &index, DetailOwners::Edges(&path_edges))?;
            Ok(Part::within_limits(graph, whole))
        })?
    };
    or_whole_snapshot(part, request, cancellation)
}

/// The graph that `impact` of a selector reads. `None` when it takes the whole
/// snapshot.
pub(crate) fn load_impact_graph(
    request: &mut SnapshotReadRequest,
    query: &ImpactRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<GraphSnapshot>> {
    let mut filters = query.filters().clone();
    if query.changed_since().is_some() || filters.needs_runtime_context() {
        return Ok(None);
    }
    filters.sort_edge_kinds();
    let part = read_part(request, cancellation, |source| {
        let reach = EdgeReach {
            reverse: true,
            depth: filters.depth,
            until: None,
            // The conditions of an edge are not in the index.
            limit: filters.conditions.is_empty().then(|| filters.max_edges + 1),
        };
        read_reachable(source, query.selector(), reach, |axes| {
            filters.allows_edge_axes(&axes.kind, &axes.phase, &axes.profile_id)
        })
    })?;
    Ok(part
        .filter(|part| part.whole.evidence_per_owner <= MAX_UNRESOLVED_EVIDENCE_PER_SITE)
        .map(|part| part.graph))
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
            endpoints.iter(),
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

/// The scan and the sites that `unresolved` lists. `None` when it takes the
/// whole snapshot.
pub(crate) fn unresolved_from_part(
    request: &mut SnapshotReadRequest,
    query: &UnresolvedRequest,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<Option<(String, Vec<UnresolvedResult>)>> {
    read_part(request, cancellation, |source| {
        let index = source.edge_index()?;
        let mut phases = index
            .axes()
            .iter()
            .map(|axes| axes.phase.as_str())
            .collect::<Vec<_>>();
        phases.sort_unstable();
        phases.dedup();
        if phases.len() > MAX_UNRESOLVED_PHASES {
            return Ok(None);
        }
        let mut graph = source.graph_of_sites(&index, "unresolved", |site| {
            filter_allows(query.kinds(), &site.kind)
        })?;
        let whole = source.add_details(&mut graph, &index, DetailOwners::Sites)?;
        if whole.evidence_per_owner > MAX_UNRESOLVED_EVIDENCE_PER_SITE {
            return Ok(None);
        }
        // Every site is visited once itself, once in its correlation, and has
        // at most one correlation of its own.
        let skipped = 3 * (whole.sites - graph.sites.len())
            + (whole.edges - graph.edges.len())
            + (whole.evidence - graph.evidence.len());
        Ok(unless_scan_limit(
            unresolved_bounded_with_budget(
                &graph,
                query,
                MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS.saturating_sub(skipped),
                &mut || cancellation.is_cancelled(),
            )
            .map(|items| (source.scan_id().to_owned(), items)),
        ))
    })?
    .transpose()
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
    };

    use depgraph_store::Store;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        impact::ImpactFilters,
        property_testing::{Choices, check},
        query::CycleLevel,
        service::{
            DepgraphCapabilitySet, DepgraphService, DepgraphServiceConfig, DepgraphServiceLimits,
        },
        service_graph::DependencyDirection,
    };

    thread_local! {
        static READ_WHOLE_SNAPSHOTS: Cell<bool> = const { Cell::new(false) };
        static PARTS_READ: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn may_read_part() -> bool {
        !READ_WHOLE_SNAPSHOTS.get()
    }

    pub(super) fn count_part(is_read: bool) {
        PARTS_READ.set(PARTS_READ.get() + usize::from(is_read));
    }

    const PROFILES: [&str; 4] = ["web:base", "web:child", "rust:base", "rust:other"];

    /// Events of a graph with every kind of record a query reads: sites of
    /// each resolution status, repeated specifiers, several phases, profiles
    /// that share one effective profile, and evidence of several kinds.
    fn random_graph(random: &mut Choices) -> Vec<Value> {
        let mut events = PROFILES
            .iter()
            .map(|id| {
                json!({"event":"profile_declared","profile":{
                    "id":id,"language":&id[..id.find(':').expect("prefix")],
                    "target":if *id == "web:child" {"browser"} else {"node"},
                    "features":[],"environment":{},
                    "properties":if *id == "web:child" {
                        json!({"parent_profile_id":"web:base"})
                    } else {
                        json!({})
                    }
                }})
            })
            .collect::<Vec<_>>();
        let nodes = 24 + random.below(24);
        let kinds = [
            "file",
            "symbol",
            "type",
            "route",
            "external_system",
            "unknown_target",
            "package_instance",
        ];
        let node_kinds = (0..nodes)
            .map(|node| {
                if node < kinds.len() {
                    kinds[node]
                } else {
                    // A resolved site cannot target the other kinds.
                    random.pick(&["file", "symbol", "type", "route", "package_instance"])
                }
            })
            .collect::<Vec<_>>();
        for (node, kind) in node_kinds.iter().enumerate() {
            // Display names repeat, which makes some selectors ambiguous.
            let name = format!("name{}", random.below(nodes));
            events.push(json!({"event":"node_upsert","node":{
            "id":format!("{kind}:{node}"),"kind":kind,
            "locator":format!("src/{node}.ts"),"display_name":name,
            "properties":{
                "path":format!("src/{node}.ts"),"name":name,"version":"1",
                "package_manager":random.pick(&["npm", ""]),
                "canonical_identity":{"resolver_identity":format!("resolver {name}")}
            }}}));
        }
        let id = |node: usize| format!("{}:{node}", node_kinds[node]);
        let evidence = |random: &mut Choices, kinds: &[&str]| {
            // More than an owner may have in `impact` is rare.
            let lines = if random.below(400) == 399 {
                MAX_UNRESOLVED_EVIDENCE_PER_SITE + 1
            } else {
                1 + random.below(2)
            };
            (0..lines)
                .map(|line| {
                    json!({"kind":random.pick(kinds),"extractor":"test",
                        "extractor_version":"1","path":"src/a.ts","start_line":line + 1,
                        "start_column":1,"end_line":line + 1,"end_column":2,
                        "properties":{"build_run_id":"run"}})
                })
                .collect::<Vec<_>>()
        };
        let condition = |random: &mut Choices| match random.below(3) {
            0 => json!({"op":"all","conditions":[]}),
            1 => json!({"op":"eq","key":"os","value":"linux"}),
            _ => json!({"op":"eq","key":"os","value":"macos"}),
        };
        let mut edges = Vec::new();
        for site in 0..40 + random.below(60) {
            let source = id(random.below(nodes));
            let profile = random.pick(&PROFILES);
            let (status, targets) = match random.below(8) {
                0 => ("external", vec![id(4)]),
                1 | 2 => ("unresolved", vec![id(5)]),
                3 => {
                    let first = random.below(nodes - 1);
                    ("candidates", vec![id(first), id(first + 1)])
                }
                _ => {
                    let target = 6 + random.below(nodes - 6);
                    ("resolved", vec![id(target)])
                }
            };
            let condition = condition(random);
            let evidence = evidence(random, &["source", "semantic", "build"]);
            for (number, target) in targets.iter().enumerate() {
                edges.push(json!({"event":"edge_upsert","edge":{
                    "id":format!("edge:{site}:{number}"),"site_id":format!("site:{site}"),
                    "source":source,"target":target,
                    "kind":random.pick(&["imports", "calls", "contains"]),
                    "phase":random.pick(&["static", "semantic", "build"]),
                    "environment":"node","profile_id":profile,"resolution_status":status,
                    "precision":"exact","condition":condition,"generated":false,
                    "evidence":evidence}}));
            }
            events.push(json!({"event":"dependency_site","site":{
                "id":format!("site:{site}"),"source":source,
                "kind":random.pick(&["import", "call"]),
                "specifier":format!("./{}", random.below(3)),"profile_id":profile,
                "resolution_status":status,"precision":"exact","condition":condition,
                "target_ids":targets,"reason":"reason","evidence":evidence}}));
        }
        for edge in 0..random.below(12) {
            edges.push(json!({"event":"edge_upsert","edge":{
                "id":format!("edge:plain:{edge}"),"site_id":null,
                "source":id(random.below(nodes)),"target":id(random.below(nodes)),
                "kind":random.pick(&["contains", "declares"]),"phase":"static",
                "environment":"node","profile_id":random.pick(&PROFILES),
                "resolution_status":"resolved","precision":"exact",
                "condition":condition(random),"generated":false,
                "evidence":evidence(random, &["source"])}}));
        }
        events.extend(edges);
        let coverage = |profile: Option<&str>| {
            let [resolved, candidates, external, unresolved] =
                ["resolved", "candidates", "external", "unresolved"].map(|status| {
                    events
                        .iter()
                        .map(|event| &event["site"])
                        .filter(|site| site["resolution_status"] == status)
                        .filter(|site| profile.is_none_or(|id| site["profile_id"] == id))
                        .count()
                });
            json!({
                "profiles":if profile.is_some() { 1 } else { PROFILES.len() },
                "files_discovered":0,"files_analyzed":0,"files_skipped":0,
                "dependency_sites":resolved + candidates + external + unresolved,
                "resolved":resolved,"candidates":candidates,"external":external,
                "unresolved":unresolved,"unsupported_syntax":0,"project_code_executed":false,
                "completeness":["syntax-complete"],"reasons":[]
            })
        };
        let mut completions = PROFILES
            .iter()
            .map(|id| {
                json!({"event":"profile_completed","profile_id":id,"coverage":coverage(Some(id))})
            })
            .collect::<Vec<_>>();
        completions.push(json!({"event":"scan_completed","coverage":coverage(None)}));
        events.extend(completions);
        for (at, event) in events.iter_mut().enumerate() {
            event["scan_id"] = json!("scan");
            event["adapter"] = json!("web");
            event["seq"] = json!(at + 1);
        }
        events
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

    /// Answers `ask` from a part and from the whole of the snapshot.
    fn assert_same_answer<T: std::fmt::Debug>(
        answers: &RefCell<BTreeMap<&'static str, Answers>>,
        query: &'static str,
        name: &str,
        ask: impl Fn() -> DepgraphServiceResult<T>,
    ) {
        PARTS_READ.set(0);
        READ_WHOLE_SNAPSHOTS.set(false);
        let from_part = ask();
        let parts = PARTS_READ.get();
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
        answers.from_part += parts;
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
        let answers = RefCell::default();
        check("partial-snapshot", 12, |random| {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("graph.db");
            let mut store = Store::open(&path)?;
            store.start_scan("scan", directory.path(), false)?;
            store.ingest_events(&random_graph(random).iter().collect::<Vec<_>>())?;
            store.finish_scan("scan", "completed", None, true)?;
            drop(store);
            let service = DepgraphService::new(DepgraphServiceConfig::new(
                directory.path(),
                &path,
                DepgraphCapabilitySet::read_only(),
                DepgraphServiceLimits::default(),
            )?);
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
                let owned =
                    |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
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
                let impact = ImpactRequest::try_new(from, None, filters)?
                    .with_allow_partial(random.chance(50));
                assert_same_answer(&answers, "impact", &name, || {
                    service.impact(&mut snapshot()?, &impact, &token)
                });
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
                }
            }
            Ok(())
        });
        let answers = answers.into_inner();
        assert_eq!(answers.len(), 5);
        for (query, found) in answers {
            let asked = found.results + found.errors;
            assert!(
                found.results > 20 && found.from_part * 2 > asked,
                "{query}: {found:?}"
            );
        }
    }
}
