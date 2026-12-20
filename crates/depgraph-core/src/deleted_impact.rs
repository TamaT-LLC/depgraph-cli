//! 基準スナップショットで、削除対象ごとに逆方向の最短経路を求める。
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use depgraph_store::{EdgeRecord, NodeRecord, diff_graph_snapshots};
use serde::{Deserialize, Serialize};

use crate::{
    CancellationToken, DepgraphResourceLimit, DepgraphServiceError, DepgraphServiceResult,
    GitChangedSet, GraphQueryFilter, GraphSnapshot, ImpactFilters,
    impact::{map_changed_set_cancellable, paths_changed_set, reverse_impact_adjacency},
    query::{PathStep, PathStepMaterializer},
    service_graph::{
        check_impact_cancellation, impact_service_error, preflight_impact_snapshot,
        validate_impact_ref_and_filters,
    },
    service_limits::{
        MAX_DEPENDENCY_PATH_STEPS, MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS, MAX_IMPACT_MATERIALIZED_PATH_STEPS,
    },
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeletedImpactResult {
    pub base_scan_id: String,
    pub target_scan_id: Option<String>,
    /// パス指定時は基準側でパスに対応したノード。比較時は確定したリネームを除く消失ノード。
    pub deleted_nodes: Vec<NodeRecord>,
    pub unmapped_paths: Vec<String>,
    /// 削除ノード ID、深さ、依存元 ID の順。削除対象同士の依存も含む。
    pub impacts: Vec<DeletedImpactNode>,
    pub affected_route_ids: Vec<String>,
    pub affected_package_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeletedImpactNode {
    pub deleted_node_id: String,
    pub node: NodeRecord,
    /// 比較先がなければ未判定。同じ ID または確定したリネーム先が存在すれば生存扱い。
    pub still_present_in_target: Option<bool>,
    pub depth: usize,
    pub dependency_path: Vec<PathStep>,
}

/// Git の削除とリネーム元を取り出す。コピー元は残るため除外する。
pub fn deleted_paths(changes: &GitChangedSet) -> impl Iterator<Item = &str> {
    changes
        .changes
        .iter()
        .filter_map(|change| match change.status.as_str() {
            "D" | "deleted" => change.old_path.as_deref().or(change.new_path.as_deref()),
            "renamed" | "R" => change.old_path.as_deref(),
            status
                if status
                    .strip_prefix('R')
                    .is_some_and(|score| score.parse::<u8>().is_ok_and(|n| n <= 100)) =>
            {
                change.old_path.as_deref()
            }
            _ => None,
        })
}

/// 削除パス（Git の場合は [deleted_paths]）を基準側の証拠とノード属性に照合する。
pub fn deleted_code_impact(
    base: &GraphSnapshot,
    paths: impl IntoIterator<Item = impl AsRef<str>>,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
    validate_impact_ref_and_filters(None, filters)?;
    let changes = paths_changed_set(paths, || cancellation.is_cancelled())?;
    preflight_impact_snapshot(base, cancellation)?;
    let mappings = map_changed_set_cancellable(base, &changes, &mut || cancellation.is_cancelled())
        .map_err(|error| impact_service_error(error, cancellation))?;
    let mut ids = BTreeSet::new();
    let mut unmapped = Vec::new();
    for mapping in mappings {
        check_impact_cancellation(cancellation)?;
        if mapping.correlated_node_ids.is_empty() {
            unmapped.extend(mapping.change.new_path);
        }
        for id in mapping.correlated_node_ids {
            check_impact_cancellation(cancellation)?;
            ids.insert(id);
            limit(
                ids.len(),
                filters.max_nodes,
                DepgraphResourceLimit::ImpactNodes,
            )?;
        }
    }
    analyze(
        base,
        None,
        unmapped,
        |id| ids.contains(id),
        filters,
        cancellation,
    )
}

/// 同じファイル内の消失シンボルも調べる。Store が確定したリネームだけを除く。
pub fn deleted_code_impact_between(
    base: &GraphSnapshot,
    target: &GraphSnapshot,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
    validate_impact_ref_and_filters(None, filters)?;
    preflight_impact_snapshot(base, cancellation)?;
    check_impact_cancellation(cancellation)?;
    limit(
        target.nodes.len(),
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        DepgraphResourceLimit::PreprocessingWorkItems,
    )?;
    let mut added = BTreeSet::new();
    for node in &target.nodes {
        check_impact_cancellation(cancellation)?;
        added.insert(node.id.as_str());
    }
    let mut removed = BTreeSet::new();
    for node in &base.nodes {
        check_impact_cancellation(cancellation)?;
        if !added.remove(node.id.as_str()) {
            removed.insert(node.id.as_str());
        }
    }
    if !removed.is_empty() && !added.is_empty() {
        let diff = diff_graph_snapshots(
            &base.scan.id,
            &target.scan.id,
            rename_input(base, &removed, cancellation)?,
            rename_input(target, &added, cancellation)?,
        );
        check_impact_cancellation(cancellation)?;
        for rename in diff.map_err(DepgraphServiceError::store_operation)?.renames {
            check_impact_cancellation(cancellation)?;
            if added.contains(rename.new_id.as_str()) {
                removed.remove(rename.old_id.as_str());
            }
        }
    }
    analyze(
        base,
        Some(&target.scan.id),
        Vec::new(),
        |id| removed.contains(id),
        filters,
        cancellation,
    )
}

// Store の差分 API は入力を消費する。全グラフの複製を避け、リネーム判定に
// 必要な差分ノード、ソースのハッシュを持つファイル、宣言位置の証拠だけを渡す。
fn rename_input(
    snapshot: &GraphSnapshot,
    changed: &BTreeSet<&str>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<GraphSnapshot> {
    limit(
        snapshot
            .nodes
            .len()
            .saturating_add(snapshot.edges.len())
            .saturating_add(snapshot.evidence.len()),
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        DepgraphResourceLimit::PreprocessingWorkItems,
    )?;
    let mut nodes = Vec::new();
    for node in &snapshot.nodes {
        check_impact_cancellation(cancellation)?;
        if node.kind == "file" || changed.contains(node.id.as_str()) {
            nodes.push(node.clone());
        }
    }
    let mut edges = Vec::new();
    let mut declarations = BTreeSet::new();
    for edge in &snapshot.edges {
        check_impact_cancellation(cancellation)?;
        if matches!(edge.kind.as_str(), "declares" | "contains")
            && changed.contains(edge.target.as_str())
        {
            declarations.insert(edge.id.as_str());
            edges.push(edge.clone());
        }
    }
    let mut evidence = Vec::new();
    for record in &snapshot.evidence {
        check_impact_cancellation(cancellation)?;
        if record.owner_type == "edge" && declarations.contains(record.owner_id.as_str()) {
            evidence.push(record.clone());
        }
    }
    Ok(GraphSnapshot {
        scan: snapshot.scan.clone(),
        nodes,
        edges,
        evidence,
        profiles: vec![],
        sites: vec![],
        diagnostics: vec![],
        file_coverage: vec![],
        adapter_logs: vec![],
        coverage: Default::default(),
        profile_matrix: Default::default(),
        analysis_dependency_coverage: None,
    })
}

fn limit(count: usize, maximum: usize, kind: DepgraphResourceLimit) -> DepgraphServiceResult<()> {
    if count > maximum {
        return Err(DepgraphServiceError::resource_limit(
            kind,
            maximum as u64,
            Some(count as u64),
        ));
    }
    Ok(())
}

fn analyze(
    base: &GraphSnapshot,
    target_id: Option<&str>,
    unmapped_paths: Vec<String>,
    is_deleted: impl Fn(&str) -> bool,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
    check_impact_cancellation(cancellation)?;
    let mut deleted = BTreeMap::new();
    for node in &base.nodes {
        check_impact_cancellation(cancellation)?;
        if is_deleted(&node.id) {
            deleted.insert(node.id.as_str(), node);
            limit(
                deleted.len(),
                filters.max_nodes,
                DepgraphResourceLimit::ImpactNodes,
            )?;
        }
    }
    let mut result = DeletedImpactResult {
        base_scan_id: base.scan.id.clone(),
        target_scan_id: target_id.map(str::to_owned),
        deleted_nodes: Vec::new(),
        unmapped_paths,
        impacts: Vec::new(),
        affected_route_ids: Vec::new(),
        affected_package_ids: Vec::new(),
    };
    if deleted.is_empty() {
        return Ok(result);
    }
    let mut cancelled = || cancellation.is_cancelled();
    let error = |source| impact_service_error(source, cancellation);
    let reverse = reverse_impact_adjacency(base, filters, &mut cancelled).map_err(error)?;
    let mut traversal = Traversal::default();
    for (id, node) in deleted {
        check_impact_cancellation(cancellation)?;
        result.deleted_nodes.push(node.clone());
        traversal.search(id, &reverse, filters, cancellation)?;
    }
    if traversal.paths.is_empty() {
        return Ok(result);
    }
    // インデックスには到達したノードだけを保持する。
    let mut nodes = BTreeMap::new();
    for node in &base.nodes {
        check_impact_cancellation(cancellation)?;
        if traversal.nodes.contains(node.id.as_str()) {
            nodes.insert(node.id.as_str(), node);
        }
    }
    let evidence_filter = GraphQueryFilter {
        phases: filters.phases.clone(),
        profiles: filters.profiles.clone(),
        sessions: filters.sessions.clone(),
        environments: filters.environments.clone(),
    };
    let mut steps = PathStepMaterializer::new(
        base,
        &evidence_filter,
        traversal.paths.values().flatten().copied(),
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut cancelled,
    )
    .map_err(error)?;
    let mut routes = BTreeSet::new();
    let mut packages = BTreeSet::new();
    for ((seed, depth, id), path) in traversal.paths {
        check_impact_cancellation(cancellation)?;
        let &node = nodes.get(id).ok_or(DepgraphServiceError::Integrity)?;
        match node.kind.as_str() {
            "route" => {
                routes.insert(node.id.clone());
            }
            "package" | "package_instance" => {
                packages.insert(node.id.clone());
            }
            "module"
                if node
                    .properties
                    .get("package_path")
                    .and_then(serde_json::Value::as_str)
                    .is_some() =>
            {
                // Go のパッケージ宣言は module として記録される。
                packages.insert(node.id.clone());
            }
            _ => {}
        }
        let dependency_path = path
            .into_iter()
            .map(|edge| steps.materialize(edge, &mut cancelled))
            .collect::<anyhow::Result<_>>()
            .map_err(error)?;
        result.impacts.push(DeletedImpactNode {
            node: node.clone(),
            deleted_node_id: seed.to_owned(),
            depth,
            still_present_in_target: target_id.map(|_| !is_deleted(id)),
            dependency_path,
        });
    }
    result.affected_route_ids = routes.into_iter().collect();
    result.affected_package_ids = packages.into_iter().collect();
    check_impact_cancellation(cancellation)?;
    Ok(result)
}

// 全起点でノード・辺を一意に数える。同じ辺の再訪と経路の合計長にも別の上限を課す。
#[derive(Default)]
struct Traversal<'a> {
    nodes: BTreeSet<&'a str>,
    edges: BTreeSet<&'a str>,
    visits: usize,
    steps: usize,
    paths: BTreeMap<(&'a str, usize, &'a str), Vec<&'a EdgeRecord>>,
}

impl<'a> Traversal<'a> {
    fn search(
        &mut self,
        seed: &'a str,
        reverse: &BTreeMap<&str, Vec<&'a EdgeRecord>>,
        filters: &ImpactFilters,
        cancellation: &CancellationToken,
    ) -> DepgraphServiceResult<()> {
        self.nodes.insert(seed);
        limit(
            self.nodes.len(),
            filters.max_nodes,
            DepgraphResourceLimit::ImpactNodes,
        )?;
        let mut queue = VecDeque::from([(seed, 0usize)]);
        let mut seen = BTreeSet::from([seed]);
        while let Some((id, depth)) = queue.pop_front() {
            check_impact_cancellation(cancellation)?;
            if filters.depth.is_some_and(|max| depth >= max) {
                continue;
            }
            for &edge in reverse.get(id).into_iter().flatten() {
                check_impact_cancellation(cancellation)?;
                self.visits += 1;
                limit(
                    self.visits,
                    MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
                    DepgraphResourceLimit::PreprocessingWorkItems,
                )?;
                self.edges.insert(&edge.id);
                limit(
                    self.edges.len(),
                    filters.max_edges,
                    DepgraphResourceLimit::ImpactEdges,
                )?;
                let source = edge.source.as_str();
                if !seen.insert(source) {
                    continue;
                }
                self.nodes.insert(source);
                limit(
                    self.nodes.len(),
                    filters.max_nodes,
                    DepgraphResourceLimit::ImpactNodes,
                )?;
                let distance = depth + 1;
                limit(
                    distance,
                    MAX_DEPENDENCY_PATH_STEPS,
                    DepgraphResourceLimit::ImpactPathSteps,
                )?;
                self.steps += distance;
                limit(
                    self.steps,
                    MAX_IMPACT_MATERIALIZED_PATH_STEPS,
                    DepgraphResourceLimit::ImpactPathSteps,
                )?;
                let mut path = Vec::with_capacity(distance);
                path.push(edge);
                if depth > 0 {
                    path.extend_from_slice(&self.paths[&(seed, depth, id)]);
                }
                self.paths.insert((seed, distance, source), path);
                queue.push_back((source, distance));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        GitChange,
        impact::tests::{edge, graph, lock_impact_counters},
    };
    use serde_json::json;

    fn base() -> GraphSnapshot {
        let mut base = graph();
        base.nodes[1].properties = json!({"source_path": "src/new.ts"});
        // スナップショットの証拠も最短経路上に残す。
        base.evidence
            .retain(|record| record.owner_id == "e-route-symbol");
        base.edges[0].kind = "contains".into();
        base.edges.push(edge("cycle", "file", "route", "prod"));
        base
    }

    #[test]
    fn paths_report_each_seed_shortest_paths_and_owners() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut base = base();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 6, 6)?;
        let result = deleted_code_impact(
            &base,
            ["src/new.ts", "missing", "src/new.ts"],
            &filters,
            &token,
        )?;
        assert_eq!(result.unmapped_paths, ["missing"]);
        assert_eq!(
            result
                .deleted_nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>(),
            ["file", "symbol"]
        );
        assert_eq!(result.affected_route_ids, ["route"]);
        assert_eq!(result.affected_package_ids, ["package"]);
        assert_eq!(
            result
                .impacts
                .iter()
                .map(|item| (
                    item.deleted_node_id.as_str(),
                    item.depth,
                    item.node.id.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                ("file", 1, "dev"),
                ("file", 1, "package"),
                ("file", 1, "symbol"),
                ("file", 2, "route"),
                ("file", 3, "type"),
                ("symbol", 1, "route"),
                ("symbol", 2, "file"),
                ("symbol", 2, "type"),
                ("symbol", 3, "dev"),
                ("symbol", 3, "package"),
            ]
        );
        let route = &result.impacts[3];
        assert_eq!(route.still_present_in_target, None);
        assert_eq!(
            route
                .dependency_path
                .iter()
                .map(|step| step.edge.id.as_str())
                .collect::<Vec<_>>(),
            ["e-route-symbol", "e-symbol-file"]
        );
        assert_eq!(route.dependency_path[0].evidence.len(), 1);
        assert_eq!(route.dependency_path[0].evidence[0].path, "src/route.ts");
        assert_eq!(
            serde_json::from_slice::<DeletedImpactResult>(&serde_json::to_vec(&result)?)?,
            result
        );
        base.nodes.reverse();
        base.edges.reverse();
        assert_eq!(
            deleted_code_impact(&base, ["missing", "src/new.ts"], &filters, &token)?,
            result
        );
        Ok(())
    }

    #[test]
    fn comparison_finds_deleted_symbols_inside_surviving_files_and_deleted_callers()
    -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let base = base();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(Some(2), vec![], vec![], 6, 6)?;
        let mut target = base.clone();
        target.scan.id = "after".into();
        target
            .nodes
            .retain(|node| !matches!(node.id.as_str(), "route" | "symbol"));
        target.edges.clear();
        let result = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(result.target_scan_id.as_deref(), Some("after"));
        assert_eq!(
            result
                .deleted_nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>(),
            ["route", "symbol"]
        );
        assert_eq!(
            result
                .impacts
                .iter()
                .map(|item| (
                    item.deleted_node_id.as_str(),
                    item.node.id.as_str(),
                    item.still_present_in_target
                ))
                .collect::<Vec<_>>(),
            [
                ("route", "file", Some(true)),
                ("route", "type", Some(true)),
                ("route", "dev", Some(true)),
                ("route", "package", Some(true)),
                ("route", "symbol", Some(false)),
                ("symbol", "route", Some(false)),
                ("symbol", "file", Some(true)),
                ("symbol", "type", Some(true)),
            ]
        );
        let same = deleted_code_impact_between(&base, &base, &filters, &token)?;
        assert!(same.deleted_nodes.is_empty());
        assert!(same.impacts.is_empty());
        Ok(())
    }

    #[test]
    fn confirmed_move_survives_as_a_caller_but_ambiguous_moves_remain_deletions()
    -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut base = base();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(Some(1), vec![], vec![], 6, 6)?;
        base.nodes[0].properties = json!({
            "path":"src/old.ts", "package_id":"pkg", "content_hash":format!("sha256:{}", "a".repeat(64))
        });
        let mut target = base.clone();
        target.edges.clear();
        target.nodes[0].id = "moved".into();
        target.nodes[0].properties["path"] = json!("src/moved.ts");
        let moved = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert!(moved.deleted_nodes.is_empty());
        assert!(moved.impacts.is_empty());

        target.nodes.retain(|node| node.id != "route");
        let mixed = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(mixed.deleted_nodes.len(), 1);
        assert_eq!(mixed.deleted_nodes[0].id, "route");
        assert_eq!(mixed.impacts.len(), 2);
        assert_eq!(mixed.impacts[0].node.id, "file");
        assert_eq!(mixed.impacts[0].still_present_in_target, Some(true));

        let mut copy = target.nodes[0].clone();
        copy.id = "copy".into();
        copy.properties["path"] = json!("src/copy.ts");
        target.nodes.push(copy);
        let ambiguous = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(
            ambiguous
                .deleted_nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>(),
            ["file", "route"]
        );
        Ok(())
    }

    #[test]
    fn git_deletions_and_rename_sources_only() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut changes = paths_changed_set(["keep.ts"], || false)?;
        changes
            .changes
            .extend(
                ["deleted", "D", "renamed", "R100", "copied"].map(|status| GitChange {
                    status: status.into(),
                    old_path: Some(format!("{status}.ts")),
                    new_path: Some("keep.ts".into()),
                    sources: vec![],
                    similarity: None,
                }),
            );
        assert_eq!(
            deleted_paths(&changes).collect::<Vec<_>>(),
            ["deleted.ts", "D.ts", "renamed.ts", "R100.ts"]
        );
        changes.changes.truncate(1);
        let result = deleted_code_impact(
            &base(),
            deleted_paths(&changes),
            &ImpactFilters::new(None, vec![], vec![], 1, 1)?,
            &CancellationToken::new(),
        )?;
        assert!(result.deleted_nodes.is_empty());
        assert!(result.impacts.is_empty());
        Ok(())
    }

    #[test]
    fn shared_limits_filters_and_cancellation() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let base = base();
        let token = CancellationToken::new();
        let run =
            |filters: &ImpactFilters| deleted_code_impact(&base, ["src/new.ts"], filters, &token);
        let filters = ImpactFilters::new(Some(1), vec!["prod".into()], vec![], 6, 6)?;
        let filtered = run(&filters.clone().with_edge_kind_filters(
            vec!["contains".into(), "depends_on".into()],
            vec!["contains".into()],
        )?)?;
        assert_eq!(
            filtered
                .impacts
                .iter()
                .map(|item| item.node.id.as_str())
                .collect::<Vec<_>>(),
            ["symbol", "route"]
        );
        let contains = run(&filters
            .clone()
            .with_edge_kind_filters(vec!["contains".into()], vec![])?)?;
        assert_eq!(contains.impacts.len(), 1);
        assert_eq!(contains.impacts[0].node.id, "package");
        assert!(matches!(
            run(&ImpactFilters::new(None, vec![], vec![], 1, 6)?),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::ImpactNodes,
                ..
            })
        ));
        assert!(matches!(
            run(&ImpactFilters::new(None, vec![], vec![], 6, 1)?),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::ImpactEdges,
                ..
            })
        ));
        assert!(deleted_code_impact(&base, ["../escape"], &filters, &token).is_err());
        token.cancel();
        assert!(matches!(
            run(&filters),
            Err(DepgraphServiceError::Cancelled)
        ));
        assert!(matches!(
            deleted_code_impact_between(&base, &base, &filters, &token),
            Err(DepgraphServiceError::Cancelled)
        ));
        Ok(())
    }
}
