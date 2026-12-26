//! 基準スナップショットで、削除対象ごとに逆方向の最短経路を求める。
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use depgraph_store::{EdgeRecord, NodeRecord, diff_graph_snapshots, is_declaration};
use serde::{Deserialize, Serialize};

use crate::{
    CancellationToken, DepgraphResourceLimit, DepgraphServiceError, DepgraphServiceResult,
    GitChange, GitChangedSet, GraphQueryFilter, GraphSnapshot, ImpactFilters,
    RepositoryRelativePath,
    impact::{
        ChangedNodeMapping, map_changed_set_cancellable, paths_changed_set,
        reverse_impact_adjacency,
    },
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
    /// 比較先がなければ未判定。プロファイル違いの同一対象と確定した移動先も生存扱い。
    pub still_present_in_target: Option<bool>,
    pub depth: usize,
    pub dependency_path: Vec<PathStep>,
}

/// Git の削除とリネーム元を取り出す。コピー元は残るため除外する。
pub fn deleted_paths(changes: &GitChangedSet) -> impl Iterator<Item = &str> {
    changes.changes.iter().filter_map(deleted_path)
}

pub(crate) fn deleted_path(change: &GitChange) -> Option<&str> {
    match change.status.as_str() {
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
    }
}

/// 削除パス（Git の場合は [deleted_paths]）を基準側の証拠とノード属性に照合する。
pub fn deleted_code_impact(
    base: &GraphSnapshot,
    paths: impl IntoIterator<Item = impl AsRef<str>>,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
    let changes = changes_of_deleted_paths(paths, filters, cancellation)?;
    impact_of_deleted_changes(base, &changes, filters, cancellation)
}

/// 削除パスを、照合に使う変更の一覧にする。
pub(crate) fn changes_of_deleted_paths(
    paths: impl IntoIterator<Item = impl AsRef<str>>,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<GitChangedSet> {
    validate_impact_ref_and_filters(None, filters)?;
    paths_changed_set(paths, || cancellation.is_cancelled())
}

pub(crate) fn impact_of_deleted_changes(
    base: &GraphSnapshot,
    changes: &GitChangedSet,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
    preflight_impact_snapshot(base, cancellation)?;
    let mappings = map_changed_set_cancellable(base, changes, &mut || cancellation.is_cancelled())
        .map_err(|error| impact_service_error(error, cancellation))?;
    impact_of_deleted_mappings(base, mappings, filters, cancellation)
}

/// 照合済みの変更に対応するノードを、削除対象として調べる。スナップショット全体の
/// 上限は、呼び出し側が確かめておく。
pub(crate) fn impact_of_deleted_mappings(
    base: &GraphSnapshot,
    mappings: Vec<ChangedNodeMapping>,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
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

/// 同じファイル内の消失シンボルも調べる。スナップショット内の証拠だけを使う。
pub fn deleted_code_impact_between(
    base: &GraphSnapshot,
    target: &GraphSnapshot,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<DeletedImpactResult> {
    compare_snapshots(base, target, filters, cancellation, || Ok(None))
}

pub(crate) fn compare_snapshots(
    base: &GraphSnapshot,
    target: &GraphSnapshot,
    filters: &ImpactFilters,
    cancellation: &CancellationToken,
    git_changes: impl FnOnce() -> DepgraphServiceResult<Option<GitChangedSet>>,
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
    let mut target_files = BTreeMap::new();
    for node in &target.nodes {
        check_impact_cancellation(cancellation)?;
        added.insert(node.id.as_str());
        if let Some(path) = web_file_path(node) {
            target_files.insert(node.id.as_str(), path);
        }
    }
    let mut removed = BTreeSet::new();
    let mut base_files = BTreeMap::new();
    let mut missing_python_file = false;
    for node in &base.nodes {
        check_impact_cancellation(cancellation)?;
        if let Some(path) = web_file_path(node) {
            base_files.insert(node.id.as_str(), path);
        }
        if added.remove(node.id.as_str()) {
            continue;
        }
        missing_python_file |= node.kind == "file" && node.properties["language"] == "python";
        removed.insert(node.id.as_str());
    }
    // 同じ locator を持つ未解決の依存先が複数あり得る。ID 一致を先に確定し、
    // 残りも比較先の各ノードを一度だけ使って照合する。
    if !removed.is_empty() && !added.is_empty() {
        let mut keys = BTreeMap::new();
        let target_functions = function_keys(target, &target_files, &mut keys, cancellation)?;
        let base_functions = function_keys(base, &base_files, &mut keys, cancellation)?;
        let mut candidates = BTreeMap::<_, Vec<_>>::new();
        for node in &target.nodes {
            check_impact_cancellation(cancellation)?;
            if added.contains(node.id.as_str())
                && let Some(key) = profile_independent_key(node, &target_files, &target_functions)
            {
                candidates.entry(key).or_default().push(node.id.as_str());
            }
        }
        for node in &base.nodes {
            check_impact_cancellation(cancellation)?;
            if removed.contains(node.id.as_str())
                && let Some(key) = profile_independent_key(node, &base_files, &base_functions)
                && let Some(id) = candidates.get_mut(&key).and_then(Vec::pop)
            {
                added.remove(id);
                removed.remove(node.id.as_str());
            }
        }
    }
    if !removed.is_empty() {
        preserve_collapsed_environments(base, target, &mut removed, cancellation)?;
    }
    if missing_python_file && !added.is_empty() {
        preserve_python_moves(
            base,
            target,
            git_changes,
            &mut removed,
            &mut added,
            cancellation,
        )?;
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

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum ProfileIndependentKey<'a> {
    WebFile(&'a RepositoryRelativePath),
    ModuleInitializer(RepositoryRelativePath),
    ExternalSystem(&'a str),
    Route(&'a str, Option<String>),
    UnknownTarget(&'a str),
    Framework(&'a str, String),
    Function(usize),
}

fn web_path(path: &str) -> Option<RepositoryRelativePath> {
    let portable;
    let path = if path.contains('\\') {
        portable = path.replace('\\', "/");
        portable.as_str()
    } else {
        path
    };
    RepositoryRelativePath::parse(path.trim_start_matches("./")).ok()
}

fn is_web_node(node: &NodeRecord) -> bool {
    matches!(
        node.properties["language"].as_str(),
        Some("web" | "typescript" | "javascript" | "astro" | "data")
    )
}

// Web のファイル ID はプロファイルに依存する。編集後も同じパスなら残っている。
fn web_file_path(node: &NodeRecord) -> Option<RepositoryRelativePath> {
    if node.kind != "file" || !is_web_node(node) {
        return None;
    }
    node.properties["path"]
        .as_str()
        .and_then(web_path)
        .or_else(|| web_path(node.locator.strip_prefix("file://")?))
}

fn profile_independent_key<'a>(
    node: &'a NodeRecord,
    files: &'a BTreeMap<&str, RepositoryRelativePath>,
    functions: &BTreeMap<&str, Option<usize>>,
) -> Option<ProfileIndependentKey<'a>> {
    if let Some(&key) = functions.get(node.id.as_str()) {
        return key.map(ProfileIndependentKey::Function);
    }
    let locator = node.locator.as_str();
    match node.kind.as_str() {
        "file" => files
            .get(node.id.as_str())
            .map(ProfileIndependentKey::WebFile),
        // 外部パッケージと構造上のルートには language が付かない。
        "external_system" if !locator.is_empty() => {
            Some(ProfileIndependentKey::ExternalSystem(locator))
        }
        "unknown_target" if locator.starts_with("unknown://web/") => {
            Some(ProfileIndependentKey::UnknownTarget(locator))
        }
        "route" if locator.starts_with("route://") => {
            // 同じ URL の並列ルートやルートグループは区別する。
            let identity = node
                .properties
                .get("canonical_identity")
                .map(environment_independent_identity);
            Some(ProfileIndependentKey::Route(locator, identity))
        }
        "component" | "server_function" | "middleware" => framework_identity(node)
            .map(|identity| ProfileIndependentKey::Framework(node.kind.as_str(), identity)),
        // 初期化処理はファイルごとに一つで、ID に生成元のファイル ID を含む。
        // 通常の宣言は同じパス内でも削除されるため、この照合には含めない。
        "symbol"
            if is_web_node(node)
                && node.properties["symbol_kind"] == "generated_module_initializer"
                && node.properties["generated"] == true =>
        {
            web_path(node.properties["source_path"].as_str()?)
                .map(ProfileIndependentKey::ModuleInitializer)
        }
        _ => None,
    }
}

fn environment_independent_identity(identity: &serde_json::Value) -> String {
    let mut identity = identity.clone();
    if let Some(fields) = identity.as_object_mut() {
        fields.remove("environment");
    }
    depgraph_protocol::canonical_json(&identity)
}

// フレームワークの宣言は locator にも環境に依存する ID を含む。宣言の種類と
// 名前解決の結果で識別する。ビルド観測のノードには canonical_identity がない。
fn framework_identity(node: &NodeRecord) -> Option<String> {
    if !matches!(
        node.kind.as_str(),
        "component" | "server_function" | "middleware"
    ) {
        return None;
    }
    let identity = &node.properties["canonical_identity"];
    identity["framework"].as_str()?;
    identity["resolver_identity"].as_str()?;
    Some(environment_independent_identity(identity))
}

// 同じ宣言が browser と server の両方に現れ、比較先のプロファイルでは一つに
// まとまることがある。比較先が扱わない環境の分は、宣言が残っていれば残す。
fn preserve_collapsed_environments(
    base: &GraphSnapshot,
    target: &GraphSnapshot,
    removed: &mut BTreeSet<&str>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<()> {
    let environments = target
        .profiles
        .iter()
        .filter(|profile| profile.language == "web")
        .filter_map(|profile| profile.environment["environments"].as_array())
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect::<BTreeSet<_>>();
    if environments.is_empty() {
        return Ok(());
    }
    let mut missing = Vec::new();
    for node in &base.nodes {
        check_impact_cancellation(cancellation)?;
        if removed.contains(node.id.as_str())
            && let Some(identity) = framework_identity(node)
            && node.properties["canonical_identity"]["environment"]
                .as_str()
                .is_some_and(|environment| !environments.contains(environment))
        {
            missing.push((node, identity));
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let mut remaining = BTreeSet::new();
    for node in &target.nodes {
        check_impact_cancellation(cancellation)?;
        if let Some(identity) = framework_identity(node) {
            remaining.insert((node.kind.as_str(), identity));
        }
    }
    for (node, identity) in missing {
        if remaining.contains(&(node.kind.as_str(), identity)) {
            removed.remove(node.id.as_str());
        }
    }
    Ok(())
}

// 無名関数とローカル関数の ID は、親の ID とソース上の範囲から決まる。
struct WebFunction<'a> {
    owner: &'a str,
    in_file: bool,
    path: RepositoryRelativePath,
    language: &'a str,
    package: Option<&'a str>,
    kind: &'a str,
    span: [u64; 4],
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct FunctionKey<'a> {
    /// 親の関数の番号。ファイル直下なら None。
    owner: Option<usize>,
    path: RepositoryRelativePath,
    language: &'a str,
    package: Option<&'a str>,
    kind: &'a str,
    span: [u64; 4],
}

fn web_function(node: &NodeRecord) -> Option<WebFunction<'_>> {
    let identity = &node.properties["canonical_identity"];
    // ローカル関数の親は必ずシンボルで、ファイルにはならない。
    let (owner, in_file) = match identity["identity_kind"].as_str()? {
        "anonymous" => ("generated_from", true),
        "local" => ("enclosing_symbol", false),
        _ => return None,
    };
    let language = node.properties["language"].as_str()?;
    if node.kind != "symbol" || !matches!(language, "typescript" | "javascript") {
        return None;
    }
    let span = &identity["span"];
    Some(WebFunction {
        owner: identity[owner].as_str()?,
        in_file,
        path: web_path(identity["relative_path"].as_str()?)?,
        language,
        package: identity["package_locator"].as_str(),
        kind: node.properties["symbol_kind"].as_str()?,
        span: [
            span["start_line"].as_u64()?,
            span["start_column"].as_u64()?,
            span["end_line"].as_u64()?,
            span["end_column"].as_u64()?,
        ],
    })
}

// 親をファイルまでたどり、両方のスナップショットで共通の番号を割り当てる。
// 名前付きの宣言や型を親に持つ関数の ID は環境に依存しないため、番号を付けない。
fn function_keys<'a>(
    snapshot: &'a GraphSnapshot,
    files: &BTreeMap<&str, RepositoryRelativePath>,
    keys: &mut BTreeMap<FunctionKey<'a>, usize>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeMap<&'a str, Option<usize>>> {
    let mut functions = BTreeMap::new();
    for node in &snapshot.nodes {
        check_impact_cancellation(cancellation)?;
        if let Some(function) = web_function(node) {
            functions.insert(node.id.as_str(), function);
        }
    }
    let mut resolved = BTreeMap::<&str, Option<usize>>::new();
    for &start in functions.keys() {
        let mut chain = Vec::new();
        let mut id = start;
        // 先に None を登録し、壊れたグラフで親が循環しても止まるようにする。
        while !resolved.contains_key(id)
            && let Some((&key, function)) = functions.get_key_value(id)
        {
            check_impact_cancellation(cancellation)?;
            resolved.insert(key, None);
            chain.push((key, function));
            id = function.owner;
        }
        while let Some((id, function)) = chain.pop() {
            let owner = if let Some(file) = files.get(function.owner) {
                if !function.in_file || *file != function.path {
                    continue;
                }
                None
            } else if let Some(&Some(owner)) = resolved.get(function.owner) {
                Some(owner)
            } else {
                continue;
            };
            let next = keys.len();
            let key = *keys
                .entry(FunctionKey {
                    owner,
                    path: function.path.clone(),
                    language: function.language,
                    package: function.package,
                    kind: function.kind,
                    span: function.span,
                })
                .or_insert(next);
            resolved.insert(id, Some(key));
        }
    }
    Ok(resolved)
}

// Python の名前付きシンボルは「パス#名前:同名宣言の連番」で識別される。
// ファイルが移動しても消えた宣言まで生存扱いにはしない。
fn python_node_key(node: &NodeRecord) -> Option<(&str, &str, &str)> {
    if node.properties["language"] != "python" {
        return None;
    }
    let path = node.properties["path"].as_str()?;
    match node.kind.as_str() {
        "file" => Some((path, "file", "")),
        "symbol" => {
            let resolver = node.properties["canonical_identity"]["resolver_identity"].as_str()?;
            let identity = resolver.strip_prefix(path)?.strip_prefix('#')?;
            Some((path, node.properties["symbol_kind"].as_str()?, identity))
        }
        _ => None,
    }
}

// 片方のスナップショットにしかない Python ファイルを、scan した内容のハッシュと対応付ける。
fn python_files<'a>(
    snapshot: &'a GraphSnapshot,
    changed: &BTreeSet<&str>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeMap<&'a str, Option<&'a str>>> {
    let mut files = BTreeMap::new();
    for node in &snapshot.nodes {
        check_impact_cancellation(cancellation)?;
        if changed.contains(node.id.as_str())
            && let Some((path, "file", _)) = python_node_key(node)
        {
            files.insert(path, node.properties["content_hash"].as_str());
        }
    }
    Ok(files)
}

fn python_paths_by_hash<'a>(
    files: &BTreeMap<&'a str, Option<&'a str>>,
) -> BTreeMap<&'a str, Vec<&'a str>> {
    let mut paths = BTreeMap::<_, Vec<_>>::new();
    for (&path, hash) in files {
        if let Some(hash) = hash {
            paths.entry(*hash).or_default().push(path);
        }
    }
    paths
}

// Python のパッケージはディレクトリ単位なので、パッケージの一致を求める Store の
// リネーム判定とは別に、scan した内容のハッシュだけでファイルを対応付ける。
fn preserve_python_moves(
    base: &GraphSnapshot,
    target: &GraphSnapshot,
    git_changes: impl FnOnce() -> DepgraphServiceResult<Option<GitChangedSet>>,
    removed: &mut BTreeSet<&str>,
    added: &mut BTreeSet<&str>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<()> {
    let mut before = python_files(base, removed, cancellation)?;
    let mut after = python_files(target, added, cancellation)?;
    let mut moves = BTreeMap::new();
    let destinations = python_paths_by_hash(&after);
    for (hash, old) in python_paths_by_hash(&before) {
        check_impact_cancellation(cancellation)?;
        // 移動先が足りなければ実際の削除を含み、どのファイルかは内容から決められない。
        if let Some(new) = destinations.get(hash)
            && old.len() <= new.len()
        {
            for (old, &new) in old.into_iter().zip(new) {
                before.remove(old);
                after.remove(new);
                moves.insert(old, new);
            }
        }
    }
    // ハッシュで決まらない分は、コミット間の R100 で補う。
    if !before.is_empty()
        && !after.is_empty()
        && let Some(changes) = git_changes()?
    {
        for change in &changes.changes {
            check_impact_cancellation(cancellation)?;
            if change.status == "renamed"
                && change.similarity == Some(100)
                && change.sources.iter().any(|source| source == "committed")
                && let (Some(old), Some(new)) =
                    (change.old_path.as_deref(), change.new_path.as_deref())
                && let (Some((&old, old_hash)), Some((&new, new_hash))) =
                    (before.get_key_value(old), after.get_key_value(new))
                // コミットした内容ではなく、未コミットの編集を scan した場合がある。
                && (old_hash.is_none() || new_hash.is_none() || old_hash == new_hash)
            {
                before.remove(old);
                after.remove(new);
                moves.insert(old, new);
            }
        }
    }
    if moves.is_empty() {
        return Ok(());
    }
    let mut destinations = BTreeMap::new();
    for node in &target.nodes {
        check_impact_cancellation(cancellation)?;
        if added.contains(node.id.as_str())
            && let Some(key) = python_node_key(node)
        {
            destinations.insert(key, node.id.as_str());
        }
    }
    for node in &base.nodes {
        check_impact_cancellation(cancellation)?;
        if let Some((path, kind, identity)) = python_node_key(node)
            && let Some(&new) = moves.get(path)
            && let Some(id) = destinations.remove(&(new, kind, identity))
        {
            // 同じ移動先を、後段のリネーム判定で別の削除に対応付けない。
            added.remove(id);
            removed.remove(node.id.as_str());
        }
    }
    Ok(())
}

// Store の差分 API には、リネーム判定に必要な差分ノード、ソースのハッシュを持つ
// ファイル、宣言位置の証拠だけを渡す。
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
        if is_declaration(&edge.kind) && changed.contains(edge.target.as_str()) {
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
    use crate::impact::tests::{edge, graph, lock_impact_counters, node};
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
    fn web_profile_switch_preserves_files_but_not_deleted_siblings() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut base = base();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 10, 10)?;
        base.nodes[0].properties = json!({
            "language":"typescript", "path":"src/new.ts", "profile_id":"web:browser",
            "package_id":"pkg", "content_hash":format!("sha256:{}", "a".repeat(64))
        });
        let mut manifest = base.nodes[0].clone();
        manifest.id = "manifest".into();
        manifest.properties =
            json!({"language":"data", "path":"package.json", "profile_id":"web:browser"});
        base.nodes.push(manifest);
        let mut sibling = base.nodes[0].clone();
        sibling.id = "sibling".into();
        sibling.properties["path"] = json!("src/sibling.ts");
        base.nodes.push(sibling);
        base.edges.push(edge("imports", "file", "sibling", "prod"));
        let mut target = base.clone();
        target.nodes[0].id = "edge-file".into();
        target.nodes[0].properties["profile_id"] = json!("web:edge");
        let manifest = target
            .nodes
            .iter_mut()
            .find(|n| n.id == "manifest")
            .unwrap();
        manifest.id = "edge-manifest".into();
        manifest.properties["profile_id"] = json!("web:edge");
        target.edges.clear();
        let same = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert!(same.deleted_nodes.is_empty());
        assert!(same.impacts.is_empty());
        target.nodes.pop();
        let mixed = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(mixed.deleted_nodes.len(), 1);
        assert_eq!(mixed.deleted_nodes[0].id, "sibling");
        assert_eq!(mixed.impacts[0].node.id, "file");
        assert_eq!(mixed.impacts[0].still_present_in_target, Some(true));
        Ok(())
    }

    #[test]
    fn web_profile_switch_keeps_edited_file_and_detects_removed_declaration() -> anyhow::Result<()>
    {
        let _guard = lock_impact_counters();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 10, 10)?;
        let mut base = base();
        base.nodes[0].locator = "file://src/new.ts".into();
        base.nodes[0].properties = json!({
            "language":"typescript", "path":"src/new.ts", "profile_id":"web:browser",
            "package_id":"pkg", "content_hash":format!("sha256:{}", "a".repeat(64))
        });
        base.nodes[1].properties = json!({
            "language":"typescript", "symbol_kind":"function", "source_path":"src/new.ts"
        });
        base.nodes.push(NodeRecord {
            properties: json!({
                "language":"typescript", "source_path":"src/new.ts",
                "symbol_kind":"generated_module_initializer", "generated":true,
                "canonical_identity":{"identity_kind":"generated","generated_from":"file"}
            }),
            ..node("init", "symbol", None)
        });
        base.edges.push(edge("call", "file", "symbol", "prod"));
        let mut target = base.clone();
        target.edges.clear();
        target.nodes[0].id = "edge-file".into();
        target.nodes[0].properties["profile_id"] = json!("web:edge");
        target.nodes[0].properties["content_hash"] = json!(format!("sha256:{}", "b".repeat(64)));
        let init = target.nodes.last_mut().unwrap();
        init.id = "edge-init".into();
        init.properties["canonical_identity"]["generated_from"] = json!("edge-file");

        let edited = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert!(
            edited.deleted_nodes.is_empty(),
            "{:?}",
            edited.deleted_nodes
        );
        assert!(edited.impacts.is_empty());

        target.nodes[0].properties["path"] = json!("./src\\new.ts");
        target.nodes.retain(|n| n.id != "symbol");
        let mixed = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(mixed.deleted_nodes.len(), 1);
        assert_eq!(mixed.deleted_nodes[0].id, "symbol");
        let caller = mixed
            .impacts
            .iter()
            .find(|hit| hit.node.id == "file")
            .expect("編集した依存元");
        assert_eq!(caller.still_present_in_target, Some(true));

        target.nodes[0].properties["path"] = json!(null);
        assert_eq!(
            deleted_code_impact_between(&base, &target, &filters, &token)?,
            mixed
        );
        Ok(())
    }

    #[test]
    fn web_profile_switch_matches_external_system_by_exact_locator() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 10, 10)?;
        let mut base = base();
        // Web の外部パッケージには language や profile_id が付かない。
        base.nodes.push(NodeRecord {
            locator: "package://npm:left-pad@1.3.0".into(),
            display_name: "left-pad".into(),
            properties: json!({"package_manager":"npm", "external":true}),
            ..node("browser-pkg", "external_system", None)
        });
        base.edges
            .push(edge("import", "file", "browser-pkg", "prod"));
        let mut target = base.clone();
        target.edges.clear();
        target.nodes.last_mut().unwrap().id = "edge-pkg".into();
        let same = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert!(same.deleted_nodes.is_empty());
        assert!(same.impacts.is_empty());

        target.nodes.last_mut().unwrap().locator = "package://npm:left-pad@1.2.0".into();
        let changed = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(changed.deleted_nodes.len(), 1);
        assert_eq!(changed.deleted_nodes[0].id, "browser-pkg");
        assert_eq!(changed.impacts[0].node.id, "file");
        assert_eq!(changed.impacts[0].still_present_in_target, Some(true));
        Ok(())
    }

    fn web_snapshot(environment: &str) -> GraphSnapshot {
        let mut snapshot = graph();
        snapshot.edges.clear();
        snapshot.evidence.clear();
        let file = format!("file-{environment}");
        snapshot.nodes = vec![
            NodeRecord {
                locator: "route://next/demo/".into(),
                properties: json!({"framework":"next", "pattern":"/", "environment":environment,
                    "source_path":"app/page.tsx"}),
                ..node(&format!("route-{environment}"), "route", None)
            },
            NodeRecord {
                locator: "route://next/npm%3Aworkspace%3Ademo/#next-app-page".into(),
                properties: json!({"canonical_identity":{
                    "framework":"next", "package_locator":"npm:workspace:demo",
                    "route_kind":"next-app-page", "environment":environment,
                    "router_instance":"next:npm:workspace:demo:app", "route_pattern":"/"
                }}),
                ..node(&format!("page-{environment}"), "route", None)
            },
            NodeRecord {
                locator: "unknown://web/unresolved-dependency".into(),
                properties: json!({"language":"web","profile_id":environment}),
                ..node(&format!("unknown-{environment}"), "unknown_target", None)
            },
        ];
        for line in [1, 2] {
            let span =
                json!({"start_line":line, "start_column":11, "end_line":line, "end_column":21});
            snapshot.nodes.push(NodeRecord {
                display_name: "anonymous function".into(),
                properties: json!({
                    "language":"typescript", "symbol_kind":"anonymous_function",
                    "source_path":"main.ts", "source_span":span, "profile_id":environment,
                    "canonical_identity":{
                        "language":"typescript", "package_locator":"npm:workspace:demo",
                        "identity_kind":"anonymous", "symbol_kind":"anonymous_function",
                        "generated_from":file, "relative_path":"main.ts", "span":span
                    }
                }),
                ..node(&format!("anonymous-{line}-{environment}"), "symbol", None)
            });
        }
        // 親が子よりも後に格納されていても生成元のファイルを解決できる。
        snapshot.nodes.push(NodeRecord {
            locator: "file://main.ts".into(),
            properties: json!({"language":"typescript","path":"main.ts","profile_id":environment}),
            ..node(&file, "file", None)
        });
        snapshot
    }

    #[test]
    fn web_profile_switch_keeps_routes_unknown_targets_and_file_callbacks() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let result = deleted_code_impact_between(
            &web_snapshot("browser"),
            &web_snapshot("edge"),
            &ImpactFilters::new(None, vec![], vec![], 10, 10)?,
            &CancellationToken::new(),
        )?;
        let deleted: Vec<_> = result.deleted_nodes.iter().map(|node| &node.id).collect();
        assert!(deleted.is_empty(), "{deleted:?}");
        assert!(result.impacts.is_empty());
        Ok(())
    }

    #[test]
    fn web_profile_switch_reports_only_removed_endpoints_and_callback() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut base = web_snapshot("browser");
        base.edges.push(edge(
            "call",
            "anonymous-2-browser",
            "unknown-browser",
            "browser",
        ));
        let mut target = web_snapshot("edge");
        target
            .nodes
            .retain(|n| !matches!(n.id.as_str(), "anonymous-1-edge" | "unknown-edge"));
        let route = target
            .nodes
            .iter_mut()
            .find(|n| n.id == "route-edge")
            .unwrap();
        route.locator = "route://next/demo/about".into();
        route.properties["pattern"] = json!("/about");
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 10, 10)?;
        let result = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(
            result
                .deleted_nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>(),
            ["anonymous-1-browser", "route-browser", "unknown-browser"]
        );
        assert_eq!(result.impacts.len(), 1);
        assert_eq!(result.impacts[0].node.id, "anonymous-2-browser");
        assert_eq!(result.impacts[0].still_present_in_target, Some(true));

        target.nodes.retain(|n| n.kind != "symbol");
        let both = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(both.deleted_nodes.len(), 4);
        assert_eq!(both.impacts[0].still_present_in_target, Some(false));
        Ok(())
    }

    #[test]
    fn web_profile_switch_distinguishes_route_groups_at_the_same_url() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut base = web_snapshot("browser");
        let mut group = base
            .nodes
            .iter()
            .find(|n| n.id == "page-browser")
            .unwrap()
            .clone();
        group.id = "group-browser".into();
        group.properties["canonical_identity"]["route_groups"] = json!(["admin"]);
        base.nodes.insert(0, group);
        let result = deleted_code_impact_between(
            &base,
            &web_snapshot("edge"),
            &ImpactFilters::new(None, vec![], vec![], 10, 10)?,
            &CancellationToken::new(),
        )?;
        assert_eq!(result.deleted_nodes.len(), 1);
        assert_eq!(result.deleted_nodes[0].id, "group-browser");
        Ok(())
    }

    #[test]
    fn web_profile_switch_reserves_exact_ids_and_consumes_each_target_once() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut base = web_snapshot("browser");
        let mut other = base
            .nodes
            .iter()
            .find(|n| n.kind == "unknown_target")
            .unwrap()
            .clone();
        other.id = "unknown-shared".into();
        other.properties["profile_id"] = json!("shared");
        base.nodes.push(other.clone());
        let mut target = web_snapshot("edge");
        target.nodes.push(other);
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 10, 10)?;
        let same = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert!(same.deleted_nodes.is_empty());

        target.nodes.retain(|n| n.id != "unknown-edge");
        let exact = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(exact.deleted_nodes.len(), 1);
        assert_eq!(exact.deleted_nodes[0].id, "unknown-browser");

        target.nodes.last_mut().unwrap().id = "unknown-other".into();
        let single = deleted_code_impact_between(&base, &target, &filters, &token)?;
        assert_eq!(single.deleted_nodes.len(), 1);
        assert_eq!(single.deleted_nodes[0].kind, "unknown_target");
        Ok(())
    }

    #[test]
    fn web_profile_switch_does_not_match_callbacks_owned_by_symbols() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let base = web_snapshot("browser");
        let mut target = web_snapshot("edge");
        let nested = target
            .nodes
            .iter_mut()
            .find(|n| n.id == "anonymous-1-edge")
            .unwrap();
        nested.properties["canonical_identity"]["generated_from"] = json!("anonymous-2-edge");
        let result = deleted_code_impact_between(
            &base,
            &target,
            &ImpactFilters::new(None, vec![], vec![], 10, 10)?,
            &CancellationToken::new(),
        )?;
        assert_eq!(result.deleted_nodes.len(), 1);
        assert_eq!(result.deleted_nodes[0].id, "anonymous-1-browser");
        Ok(())
    }

    fn web_profile(environments: &[&str]) -> depgraph_store::ProfileRecord {
        depgraph_store::ProfileRecord {
            id: format!("web:{}", environments.join(",")),
            language: "web".into(),
            toolchain: None,
            command: None,
            target: None,
            features: vec![],
            environment: json!({"mode":"production", "environments":environments}),
            source_revision: None,
            properties: json!({}),
            coverage: None,
        }
    }

    fn framework_node(kind: &str, name: &str, environment: &str) -> NodeRecord {
        let (framework, role) = match kind {
            "component" => ("next", "next-page-component"),
            "server_function" => ("tanstack-start", "tanstack-start-server-function"),
            _ => ("tanstack-start", "tanstack-start-request-middleware"),
        };
        let id = format!("{name}-{environment}");
        let resolver = format!("definition:[\"module\",\"src/app.tsx\",\"{name}\"]");
        NodeRecord {
            // Web ワーカーの locator は環境に依存する ID を含む。
            locator: format!("{kind}://{framework}/npm%3Aworkspace%3Ademo/{id}"),
            display_name: name.into(),
            properties: json!({
                "framework":framework, "environment":environment, "source_path":"src/app.tsx",
                "canonical_identity":{
                    "framework":framework, "package_locator":"npm:workspace:demo",
                    format!("{kind}_kind"):role, "environment":environment,
                    "resolver_identity":resolver
                }
            }),
            ..node(&id, kind, None)
        }
    }

    // describe のコールバック -> it のコールバック -> ローカル関数 -> 無名関数。
    const NESTED_CALLABLES: [(&str, &str, &str, [u64; 4]); 6] = [
        ("suite", "anonymous_function", "", [1, 19, 12, 2]),
        ("first", "anonymous_function", "suite", [2, 15, 6, 4]),
        ("second", "anonymous_function", "suite", [7, 16, 11, 4]),
        ("helper", "local_function", "first", [3, 5, 5, 6]),
        ("arrow", "local_function_variable", "second", [8, 11, 10, 6]),
        ("inner", "anonymous_function", "helper", [4, 14, 4, 21]),
    ];

    fn nested_snapshot(environment: &str) -> GraphSnapshot {
        let mut snapshot = graph();
        snapshot.edges.clear();
        snapshot.evidence.clear();
        snapshot.profiles = vec![web_profile(&[environment])];
        snapshot.nodes = [
            ("component", "HomePage"),
            ("component", "SettingsPage"),
            ("server_function", "saveUser"),
            ("server_function", "loadUser"),
            ("middleware", "auth"),
            ("middleware", "logging"),
        ]
        .map(|(kind, name)| framework_node(kind, name, environment))
        .into();
        // 子を親より先に置き、格納順に依存しないことも確かめる。
        for (name, kind, owner, span) in NESTED_CALLABLES.into_iter().rev() {
            let (identity_kind, origin) = if kind == "anonymous_function" {
                ("anonymous", "generated_from")
            } else {
                ("local", "enclosing_symbol")
            };
            let owner = if owner.is_empty() { "file" } else { owner };
            let span = json!({"start_line":span[0], "start_column":span[1],
                "end_line":span[2], "end_column":span[3]});
            snapshot.nodes.push(NodeRecord {
                properties: json!({
                    "language":"typescript", "symbol_kind":kind, "source_path":"main.test.ts",
                    "source_span":span, "profile_id":environment,
                    "canonical_identity":{
                        "language":"typescript", "package_locator":"npm:workspace:demo",
                        "identity_kind":identity_kind, "symbol_kind":kind,
                        origin:format!("{owner}-{environment}"),
                        "relative_path":"main.test.ts", "span":span
                    }
                }),
                ..node(&format!("{name}-{environment}"), "symbol", None)
            });
        }
        snapshot.nodes.push(NodeRecord {
            locator: "file://main.test.ts".into(),
            properties: json!({"language":"typescript","path":"main.test.ts"}),
            ..node(&format!("file-{environment}"), "file", None)
        });
        snapshot
    }

    fn deleted_ids(base: &GraphSnapshot, target: &GraphSnapshot) -> anyhow::Result<Vec<String>> {
        let result = deleted_code_impact_between(
            base,
            target,
            &ImpactFilters::new(None, vec![], vec![], 2_000, 10)?,
            &CancellationToken::new(),
        )?;
        Ok(result.deleted_nodes.into_iter().map(|n| n.id).collect())
    }

    #[test]
    fn web_profile_switch_keeps_framework_nodes_and_nested_functions() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        for (from, to) in [("browser", "edge"), ("edge", "browser")] {
            assert_eq!(
                deleted_ids(&nested_snapshot(from), &nested_snapshot(to))?,
                Vec::<String>::new(),
                "{from} -> {to}"
            );
        }
        Ok(())
    }

    #[test]
    fn web_profile_switch_reports_each_removed_framework_node_and_nested_function()
    -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let base = nested_snapshot("browser");
        for (removed, expected) in [
            (&["HomePage"][..], &["HomePage"][..]),
            (&["SettingsPage"], &["SettingsPage"]),
            (&["saveUser"], &["saveUser"]),
            (&["loadUser"], &["loadUser"]),
            (&["auth"], &["auth"]),
            (&["logging"], &["logging"]),
            (&["inner"], &["inner"]),
            (&["arrow"], &["arrow"]),
            (&["helper", "inner"], &["helper", "inner"]),
            (&["second", "arrow"], &["arrow", "second"]),
            // 親を特定できない関数は、残っているとみなさない。
            (&["first"], &["first", "helper", "inner"]),
        ] {
            let mut target = nested_snapshot("edge");
            let before = target.nodes.len();
            target
                .nodes
                .retain(|n| !removed.iter().any(|name| n.id == format!("{name}-edge")));
            assert_eq!(target.nodes.len(), before - removed.len());
            let expected: Vec<_> = expected.iter().map(|n| format!("{n}-browser")).collect();
            assert_eq!(deleted_ids(&base, &target)?, expected, "{removed:?}");
        }
        Ok(())
    }

    #[test]
    fn web_profile_switch_distinguishes_nested_functions_by_owner_kind_and_span()
    -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let base = nested_snapshot("browser");
        for (field, value) in [
            ("generated_from", json!("second-edge")),
            ("generated_from", json!("file-edge")),
            ("generated_from", json!("inner-edge")),
            ("relative_path", json!("other.test.ts")),
            ("package_locator", json!("npm:workspace:other")),
            (
                "span",
                json!({"start_line":4,"start_column":14,"end_line":4,"end_column":22}),
            ),
        ] {
            let mut target = nested_snapshot("edge");
            let inner = target.nodes.iter_mut().find(|n| n.id == "inner-edge");
            inner.unwrap().properties["canonical_identity"][field] = value.clone();
            assert_eq!(
                deleted_ids(&base, &target)?,
                ["inner-browser"],
                "{field}={value}"
            );
        }
        for (field, value) in [
            ("component_kind", "next-layout-component"),
            (
                "resolver_identity",
                "definition:[\"module\",\"src/other.tsx\",\"HomePage\"]",
            ),
            ("package_locator", "npm:workspace:other"),
        ] {
            let mut target = nested_snapshot("edge");
            let page = target.nodes.iter_mut().find(|n| n.id == "HomePage-edge");
            page.unwrap().properties["canonical_identity"][field] = json!(value);
            assert_eq!(
                deleted_ids(&base, &target)?,
                ["HomePage-browser"],
                "{field}={value}"
            );
        }
        Ok(())
    }

    #[test]
    fn web_profile_switch_resolves_deeply_nested_functions() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let deep = |environment: &str| {
            let mut snapshot = nested_snapshot(environment);
            let mut owner = format!("inner-{environment}");
            for depth in 0..1_000 {
                let mut child = snapshot
                    .nodes
                    .iter()
                    .find(|n| n.id == format!("inner-{environment}"))
                    .expect("最も内側の関数")
                    .clone();
                child.id = format!("deep-{depth}-{environment}");
                child.properties["canonical_identity"]["generated_from"] = json!(owner);
                owner.clone_from(&child.id);
                snapshot.nodes.push(child);
            }
            snapshot
        };
        let base = deep("browser");
        let mut target = deep("edge");
        assert_eq!(deleted_ids(&base, &target)?, Vec::<String>::new());
        target.nodes.pop();
        assert_eq!(deleted_ids(&base, &target)?, ["deep-999-browser"]);
        Ok(())
    }

    #[test]
    fn web_profile_switch_keeps_a_component_whose_environments_collapse() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        // Astro の client:* を付けたコンポーネントは server と browser の両方に現れる。
        let snapshot = |available: &[&str], used: &[&str]| {
            let mut snapshot = nested_snapshot("browser");
            snapshot.profiles = vec![web_profile(available)];
            snapshot.nodes = used
                .iter()
                .map(|environment| framework_node("component", "Counter", environment))
                .collect();
            snapshot
        };
        let both = ["browser", "server"];
        let base = snapshot(&both, &both);
        for (available, used) in [(["edge"], ["edge"]), (["server"], ["server"])] {
            let target = snapshot(&available, &used);
            assert_eq!(deleted_ids(&base, &target)?, Vec::<String>::new());
            assert_eq!(deleted_ids(&target, &base)?, Vec::<String>::new());
        }
        assert_eq!(
            deleted_ids(&base, &snapshot(&["edge"], &[]))?,
            ["Counter-browser", "Counter-server"]
        );
        // 比較先のプロファイルにもある環境から消えた場合は、実際の削除として残す。
        assert_eq!(
            deleted_ids(&base, &snapshot(&both, &["server"]))?,
            ["Counter-browser"]
        );
        Ok(())
    }

    #[test]
    fn python_moves_pair_files_by_scanned_content() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        // (パス, 所属パッケージ, ハッシュ, 宣言の有無)
        type File<'a> = (&'a str, &'a str, Option<char>, bool);
        let snapshot = |files: &[File]| {
            let mut snapshot = graph();
            snapshot.edges.clear();
            snapshot.evidence.clear();
            snapshot.nodes.clear();
            for &(path, package, hash, declares) in files {
                let mut file = node(path, "file", Some(path));
                file.properties["language"] = json!("python");
                file.properties["package_locator"] = json!(package);
                if let Some(hash) = hash {
                    file.properties["content_hash"] =
                        json!(format!("sha256:{}", hash.to_string().repeat(64)));
                }
                snapshot.nodes.push(file);
                if declares {
                    snapshot.nodes.push(NodeRecord {
                        display_name: "run".into(),
                        properties: json!({
                            "language":"python", "path":path, "symbol_kind":"function",
                            "package_locator":package,
                            "start_line":1, "start_column":1, "end_line":2, "end_column":13,
                            "canonical_identity":{
                                "identity_kind":"named", "language":"python",
                                "package_locator":package, "symbol_kind":"function",
                                "resolver_identity":format!("{path}#run:0")
                            }
                        }),
                        ..node(&format!("{path}#run"), "symbol", None)
                    });
                }
            }
            snapshot
        };
        let check = |base: &[File], target: &[File], expected: &[&str]| -> anyhow::Result<()> {
            let deleted = deleted_ids(&snapshot(base), &snapshot(target))?;
            assert_eq!(deleted, expected, "{base:?} -> {target:?}");
            Ok(())
        };
        let old = ("old.py", "root", Some('a'), true);
        let gone = ["old.py", "old.py#run"];
        check(&[old], &[("new.py", "root", Some('a'), true)], &[])?;
        check(&[old], &[("new.py", "root", Some('b'), true)], &gone)?;
        // パッケージをまたぐ移動も、内容が同じなら残す。
        check(&[old], &[("pkg/new.py", "pkg", Some('a'), true)], &[])?;
        // どちらかにハッシュがなければ、内容が同じとは言えない。
        check(&[old], &[("new.py", "root", None, true)], &gone)?;
        check(
            &[("old.py", "root", None, true)],
            &[("new.py", "root", Some('a'), true)],
            &gone,
        )?;
        // 以前からある同じ内容のファイルは、移動先ではない。
        let twin = ("twin.py", "root", Some('a'), true);
        check(&[old, twin], &[twin], &gone)?;

        // 空の __init__.py を持つディレクトリをまとめて移しても、全件残る。
        let package = [
            ("a/__init__.py", "a", Some('e'), false),
            ("a/b/__init__.py", "a/b", Some('e'), false),
        ];
        let renamed = [
            ("z/__init__.py", "z", Some('e'), false),
            ("z/b/__init__.py", "z/b", Some('e'), false),
        ];
        check(&package, &renamed, &[])?;
        // 移動先が足りなければ実際の削除を含むが、どれかは決められない。
        check(
            &package,
            &renamed[..1],
            &["a/__init__.py", "a/b/__init__.py"],
        )?;

        // コミット間の R100 で移動元が決まれば、もう一方だけを削除とする。
        let (base, target) = (
            snapshot(&[old, twin]),
            snapshot(&[("new.py", "root", Some('a'), true)]),
        );
        for (source, expected) in [
            ("committed", &["twin.py", "twin.py#run"][..]),
            (
                "worktree",
                &["old.py", "old.py#run", "twin.py", "twin.py#run"],
            ),
        ] {
            let mut changes = paths_changed_set(["new.py"], || false)?;
            changes.changes = vec![GitChange {
                status: "renamed".into(),
                old_path: Some("old.py".into()),
                new_path: Some("new.py".into()),
                sources: vec![source.into()],
                similarity: Some(100),
            }];
            let result = compare_snapshots(
                &base,
                &target,
                &ImpactFilters::new(None, vec![], vec![], 10, 10)?,
                &CancellationToken::new(),
                || Ok(Some(changes)),
            )?;
            let deleted = result.deleted_nodes.iter().map(|n| n.id.as_str());
            assert_eq!(deleted.collect::<Vec<_>>(), expected, "{source}");
        }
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
