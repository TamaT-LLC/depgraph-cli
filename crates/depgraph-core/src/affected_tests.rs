//! 逆方向の影響経路からテストを選ぶ。実行コマンドは生成しない。
use std::collections::{BTreeMap, BTreeSet, HashSet, btree_map::Entry};

use depgraph_store::{
    EdgeAxes, EdgeIndex, EdgeReach, NodeRecord, QueryGraphSource, SiteRecord, merge_nodes,
};
use serde::{Deserialize, Serialize};

use crate::{
    CancellationToken, ChangedNodeMapping, ChangedSetImpactResult, DeletedImpactResult,
    DepgraphServiceError, DepgraphServiceResult, GitChange, GraphSnapshot, ImpactResult,
    RepositoryRelativePath,
    analysis_plan::{REPOSITORY_ROOT, file_name, parent_directory},
    deleted_impact::deleted_path,
    query::PathStep,
    service_graph::check_impact_cancellation,
    service_limits::{
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS, MAX_IMPACT_MATERIALIZED_PATH_STEPS,
    },
};

const TEST_ENVIRONMENT: &str = "test";
const BUILD_UNIT: &str = "build_unit";
const CONTAINS: &str = "contains";
const PACKAGE_KINDS: [&str; 2] = ["package", "package_instance"];
/// テストを宣言する関数を import させるモジュール。
const WEB_TEST_RUNNERS: [&str; 5] = [
    "node:test",
    "bun:test",
    "vitest",
    "@jest/globals",
    "@playwright/test",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestMatchReason {
    TestProperty,
    TestTarget,
    TestPath,
    TestEnvironment,
    /// 名前ではテストと分からないが、テストランナーのモジュールを import している。
    TestRunnerImport,
    /// 影響を受けた conftest.py の適用範囲にある。経路は conftest.py から始まる。
    Conftest,
}

/// 値はリポジトリ由来のデータ。呼び出し側で検証し、シェルに展開しないこと。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "runner", rename_all = "snake_case")]
pub enum TestRunHint {
    Cargo {
        package: Option<String>,
        /// パッケージの `Cargo.toml`。リポジトリには独立したワークスペースが複数あり、
        /// 同じ名前のパッケージもあるので、`cargo test --manifest-path` に渡して区別する。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        manifest_path: Option<String>,
        integration_test: Option<String>,
    },
    Go {
        package_path: String,
    },
    Web {
        workspace: Option<String>,
        file_path: String,
    },
    Pytest {
        file_path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AffectedTest {
    pub node_id: String,
    pub language: String,
    pub file_path: Option<String>,
    pub package_name: Option<String>,
    pub workspace: Option<String>,
    pub match_reason: TestMatchReason,
    /// 変更からの距離。直接変更されたテストは 0。
    /// conftest.py の適用は辺にないため、その分だけ dependency_path より 1 大きい。
    pub depth: usize,
    pub changed_node_id: String,
    /// 変更集合なら到達した変更パス、セレクター・削除影響なら起点のノード ID。
    pub reached_from: Vec<String>,
    pub dependency_path: Vec<PathStep>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AffectedTestsResult {
    pub scan_id: String,
    pub complete: bool,
    /// 深さ、ノード ID の順。ファイル内の複数のテストは別々に残す。
    pub tests: Vec<AffectedTest>,
    /// 直接変更された未収録のテストも含む。
    pub file_paths: Vec<String>,
    /// 経路を付けずに選んだファイル。未収録のテストと、conftest.py の適用範囲にあるテストのうち、
    /// conftest.py が未収録（削除や移動元を含む）か、経路の合計が上限を超えるもの。
    /// 影響を受けた補助モジュールと、適用範囲にテストのない conftest.py も、実行はできないが含む。
    pub unmapped_test_files: Vec<String>,
    pub run_hints: Vec<TestRunHint>,
}

#[derive(Clone, Copy)]
pub enum TestImpact<'a> {
    Selector(&'a ImpactResult),
    ChangedSet(&'a ChangedSetImpactResult),
    /// 基準側のスナップショットと併用する。削除されたテストは選ばない。
    Deleted(&'a DeletedImpactResult),
}

fn property<'a>(node: &'a NodeRecord, key: &str) -> Option<&'a str> {
    node.properties.get(key)?.as_str().filter(|s| !s.is_empty())
}

fn path_of(node: &NodeRecord) -> Option<&str> {
    ["path", "source_path", "src_path", "relative_path"]
        .into_iter()
        .find_map(|key| {
            property(node, key).or_else(|| {
                node.properties
                    .get("canonical_identity")?
                    .get(key)?
                    .as_str()
            })
        })
}

fn fixture_path(path: &str) -> bool {
    path.split('/')
        .any(|part| matches!(part, "fixtures" | "testdata" | "__fixtures__"))
}

/// pytest は conftest.py を、import がなくても同じディレクトリ以下のテストすべてに適用する。
fn conftest_directory(path: &str) -> Option<&str> {
    (file_name(path) == "conftest.py").then(|| parent_directory(path))
}

/// 近い順。リポジトリのルートで終わる。
fn ancestor_directories(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(parent_directory(path)), |&directory| {
        (directory != REPOSITORY_ROOT).then(|| parent_directory(directory))
    })
}

/// `directories` のどれかの下にある。conftest.py の適用範囲を調べる。
fn is_below_any(path: &str, directories: &BTreeSet<&str>) -> bool {
    ancestor_directories(path).any(|directory| directories.contains(directory))
}

/// pytest が既定でテストを集めるファイル名。
fn pytest_file_name(path: &str) -> bool {
    let name = file_name(path);
    name.ends_with("_test.py") || (name.starts_with("test_") && name.ends_with(".py"))
}

/// python_files を変えて集めるファイルを落とさないよう、名前ではなく宣言からテストを見分ける。
/// unittest.TestCase を継ぐクラスは名前では分からないため、クラスはすべて残す。
fn may_declare_python_test(node: &NodeRecord) -> bool {
    node.kind == "symbol"
        && match property(node, "symbol_kind") {
            Some("function") => node.display_name.starts_with("test"),
            Some("class") => true,
            _ => false,
        }
}

/// tests 以下にあっても、単独ではテストとして実行できない。
fn python_support_file(path: &str) -> bool {
    file_name(path) == "conftest.py" || path.ends_with(".pyi")
}

/// `node --test`、Bun、Jest、Vitest、Cypress が既定でテストとみなすファイル名。
/// ディレクトリと、`.test.` などを途中に含む名前は [`test_path`] が見る。
fn web_test_file_name(name: &str) -> bool {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    runnable_web_path(name)
        && (matches!(stem, "test" | "spec")
            // この名前を集めるのは `node --test` だけで、JSX は対象にしない。
            || (stem.starts_with("test-") && !extension.ends_with('x'))
            || ["-test", "_spec", ".cy", ".test-d", ".spec-d"]
                .iter()
                .any(|suffix| stem.ends_with(suffix)))
}

fn test_path(path: &str) -> bool {
    if fixture_path(path) || python_support_file(path) {
        return false;
    }
    let name = file_name(path);
    path.split('/')
        .any(|part| matches!(part, "test" | "tests" | "__tests__"))
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.contains("_test.")
        || pytest_file_name(path)
        || web_test_file_name(name)
        // Django の startapp が作る。
        || name == "tests.py"
}

/// テストランナーの関数を import している。型だけの import と、`vitest/config` のような
/// 別の入口の import は含まない。
fn imports_test_runner(site: &SiteRecord) -> bool {
    matches!(site.kind.as_str(), "import" | "require" | "dynamic_import")
        && site
            .specifier
            .as_deref()
            .is_some_and(|specifier| WEB_TEST_RUNNERS.contains(&specifier))
}

/// 名前ではテストと分からないが、テストランナーを import していればテストとみなすファイル。
/// `playwright.config.ts` などの設定も同じモジュールを import するが、テストではない。
fn may_be_test_by_import(path: &str) -> bool {
    runnable_web_path(path)
        && !test_path(path)
        && !fixture_path(path)
        && !file_name(path).contains(".config.")
}

/// 環境による判定はテスト環境の辺の依存元だけに適用する。
pub fn test_match_reason(
    node: &NodeRecord,
    has_outgoing_test_edge: bool,
) -> Option<TestMatchReason> {
    let path = path_of(node);
    if path.is_some_and(|path| fixture_path(path) || python_support_file(path)) {
        return None;
    }
    // Cargo の test は通常の lib / bin でも有効なため、ターゲット種別で判定する。
    if node.kind == BUILD_UNIT
        && property(node, "language") == Some("rust")
        && let Some(kind) = property(node, "target_kind")
    {
        return (kind == "test").then_some(TestMatchReason::TestTarget);
    }
    if node
        .properties
        .get("test")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        Some(TestMatchReason::TestProperty)
    } else if ["target_kind", "variant"]
        .iter()
        .any(|key| matches!(property(node, key), Some("test" | "xtest")))
        || (property(node, "language") == Some("go")
            && matches!(
                property(node, "variant"),
                Some("internal_test" | "external_test")
            ))
    {
        Some(TestMatchReason::TestTarget)
    } else if path.is_some_and(test_path) {
        Some(TestMatchReason::TestPath)
    } else {
        has_outgoing_test_edge.then_some(TestMatchReason::TestEnvironment)
    }
}

/// 実行できる JavaScript と TypeScript。`.d.ts` などの型の宣言は除く。
fn runnable_web_path(path: &str) -> bool {
    matches!(path_language(Some(path)), "typescript" | "javascript")
        && !path
            .rsplit_once('.')
            .is_some_and(|(stem, _)| stem.ends_with(".d"))
}

fn path_language(path: Option<&str>) -> &'static str {
    match path.and_then(|p| p.rsplit_once('.')).map(|(_, ext)| ext) {
        Some("go") => "go",
        Some("rs") => "rust",
        Some("py") => "python",
        Some("tsx" | "ts" | "mts" | "cts") => "typescript",
        Some("jsx" | "js" | "mjs" | "cjs") => "javascript",
        _ => "unknown",
    }
}

fn integration_target(path: &str) -> Option<&str> {
    // src 配下の tests はクレート内のモジュール。明示された target_name は hint が優先する。
    if path.split('/').any(|part| part == "src") {
        return None;
    }
    let relative = path
        .strip_prefix("tests/")
        .or_else(|| path.rsplit_once("/tests/").map(|(_, p)| p))?;
    let target = relative
        .strip_suffix("/main.rs")
        .or_else(|| relative.strip_suffix(".rs"))?;
    (!target.contains('/')).then_some(target)
}

fn hint(
    node: Option<&NodeRecord>,
    language: &str,
    path: Option<&str>,
    package: Option<&str>,
    workspace: Option<&str>,
    cargo_package: Option<CargoPackage>,
) -> Option<TestRunHint> {
    let field = |key| node.and_then(|n| property(n, key));
    match language {
        "rust" => {
            let target = field("target_name")
                .filter(|_| field("target_kind") == Some("test"))
                .or_else(|| path.and_then(integration_target));
            (target.is_some() || package.is_some() || cargo_package.is_some()).then(|| {
                TestRunHint::Cargo {
                    package: cargo_package
                        .and_then(|package| package.name)
                        .or(package)
                        .map(str::to_owned),
                    manifest_path: cargo_package.map(|package| package.manifest_path.to_owned()),
                    integration_test: target.map(str::to_owned),
                }
            })
        }
        "go" => {
            let package_path = field("package_path")
                .or_else(|| field("import_path"))
                .map(str::to_owned)
                .or_else(|| {
                    path.map(|p| {
                        p.rsplit_once('/')
                            .map_or_else(|| ".".to_owned(), |(dir, _)| format!("./{dir}"))
                    })
                })?;
            Some(TestRunHint::Go { package_path })
        }
        "web" | "typescript" | "javascript" | "astro" | "js" | "ts" => Some(TestRunHint::Web {
            workspace: workspace.map(str::to_owned),
            file_path: path?.to_owned(),
        }),
        "python" => Some(TestRunHint::Pytest {
            file_path: path?.to_owned(),
        }),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct CargoPackage<'a> {
    name: Option<&'a str>,
    manifest_path: &'a str,
}

/// ファイルに最も近いパッケージ。`packages` はディレクトリから引ける。値が `None` の
/// ディレクトリには、グラフにパッケージのない `Cargo.toml` がある。
fn closest_cargo_package<'a>(
    packages: &BTreeMap<&str, Option<CargoPackage<'a>>>,
    path: &str,
) -> Option<CargoPackage<'a>> {
    std::iter::successors(Some(path), |path| {
        (*path != REPOSITORY_ROOT).then(|| parent_directory(path))
    })
    .skip(1)
    .find_map(|directory| packages.get(directory).copied())
    .flatten()
}

#[derive(Clone)]
struct Candidate<'a> {
    node: &'a NodeRecord,
    changed: &'a str,
    path: &'a [PathStep],
    origins: BTreeSet<&'a str>,
    /// path が node ではなく、node に適用される conftest.py から始まる。
    via_conftest: bool,
}

fn changed_candidate(node: &NodeRecord) -> Candidate<'_> {
    let changed = node.id.as_str();
    Candidate {
        node,
        changed,
        path: &[],
        origins: BTreeSet::from([changed]),
        via_conftest: false,
    }
}

fn candidate_depth(candidate: &Candidate<'_>) -> usize {
    candidate.path.len() + usize::from(candidate.via_conftest)
}

/// 到達元はすべて残し、経路は短いほうを残す。同じ長さなら辺だけでたどれる経路を優先する。
fn merge_candidate<'a>(kept: &mut Candidate<'a>, other: Candidate<'a>) {
    let rank = |candidate: &Candidate<'a>| {
        (
            candidate_depth(candidate),
            candidate.via_conftest,
            candidate.changed,
        )
    };
    if rank(&other) < rank(kept) {
        kept.changed = other.changed;
        kept.path = other.path;
        kept.via_conftest = other.via_conftest;
    }
    kept.origins.extend(other.origins);
}

fn insert_candidate<'a>(
    candidates: &mut BTreeMap<&'a str, Candidate<'a>>,
    key: &'a str,
    candidate: Candidate<'a>,
) {
    match candidates.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(candidate);
        }
        Entry::Occupied(mut entry) => merge_candidate(entry.get_mut(), candidate),
    }
}

fn collect_candidates<'a>(
    snapshot: &GraphSnapshot,
    impact: TestImpact<'a>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeMap<&'a str, Candidate<'a>>> {
    let mut candidates = BTreeMap::new();
    match impact {
        TestImpact::Selector(result) => {
            for item in &result.impacts {
                check_impact_cancellation(cancellation)?;
                let changed = item.changed_node_id.as_str();
                candidates.insert(
                    item.node.id.as_str(),
                    Candidate {
                        node: &item.node,
                        changed,
                        path: &item.dependency_path,
                        origins: BTreeSet::from([changed]),
                        via_conftest: false,
                    },
                );
            }
            // セレクターを経由しない直接変更も、テストなら実行対象に残す。
            for node in &result.changed_nodes {
                check_impact_cancellation(cancellation)?;
                candidates.insert(node.id.as_str(), changed_candidate(node));
            }
        }
        TestImpact::ChangedSet(result) => {
            for item in &result.impacts {
                check_impact_cancellation(cancellation)?;
                candidates.insert(
                    item.node.id.as_str(),
                    Candidate {
                        node: &item.node,
                        changed: &item.changed_node_id,
                        path: &item.dependency_path,
                        origins: item.changed_paths.iter().map(String::as_str).collect(),
                        via_conftest: false,
                    },
                );
            }
        }
        TestImpact::Deleted(result) => {
            if result.base_scan_id != snapshot.scan.id {
                return Err(DepgraphServiceError::InvalidInput);
            }
            let mut deleted = BTreeSet::new();
            for node in &result.deleted_nodes {
                check_impact_cancellation(cancellation)?;
                deleted.insert(node.id.as_str());
            }
            for item in &result.impacts {
                check_impact_cancellation(cancellation)?;
                if item.still_present_in_target == Some(false)
                    || deleted.contains(item.node.id.as_str())
                {
                    continue;
                }
                let changed = item.deleted_node_id.as_str();
                insert_candidate(
                    &mut candidates,
                    item.node.id.as_str(),
                    Candidate {
                        node: &item.node,
                        changed,
                        path: &item.dependency_path,
                        origins: BTreeSet::from([changed]),
                        via_conftest: false,
                    },
                );
            }
        }
    };
    Ok(candidates)
}

#[derive(Default)]
struct PytestFiles<'a> {
    tests: BTreeMap<&'a str, &'a NodeRecord>,
    /// tests 以下にあるが、テストを含まないファイル。
    helpers: BTreeSet<&'a str>,
}

fn pytest_files<'a>(
    snapshot: &'a GraphSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<PytestFiles<'a>> {
    let mut files = PytestFiles::default();
    // 名前からも宣言からもテストと決められないファイル。
    let mut undecided = BTreeMap::new();
    let mut declared = BTreeSet::new();
    for node in &snapshot.nodes {
        check_impact_cancellation(cancellation)?;
        let Some(path) = path_of(node).filter(|path| path.ends_with(".py")) else {
            continue;
        };
        if may_declare_python_test(node) {
            declared.insert(path);
        } else if node.kind == "file" && test_match_reason(node, false).is_some() {
            let tests = if pytest_file_name(path) {
                &mut files.tests
            } else {
                &mut undecided
            };
            tests.insert(path, node);
        }
    }
    // 読めなかったファイルや、中断したスキャンが読む前のファイルは、宣言がなくてもテストを含むかもしれない。
    let mut read = BTreeSet::new();
    for coverage in &snapshot.file_coverage {
        check_impact_cancellation(cancellation)?;
        if !coverage.skipped {
            read.insert(coverage.path.as_str());
        }
    }
    for (path, node) in undecided {
        check_impact_cancellation(cancellation)?;
        if declared.contains(path) || !read.contains(path) {
            files.tests.insert(path, node);
        } else {
            files.helpers.insert(path);
        }
    }
    Ok(files)
}

/// conftest.py に届いた影響を、その適用範囲のテストへ広げる。
/// 経路と到達元はテストの数だけ複製するので、上限を超える分のテストは経路を付けずに返す。
fn apply_conftests<'a>(
    candidates: &mut BTreeMap<&'a str, Candidate<'a>>,
    deleted_nodes: &'a [NodeRecord],
    files: &PytestFiles<'a>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeSet<&'a str>> {
    // 同じ conftest.py のファイルとシンボルは、ディレクトリごとに 1 つにまとめる。
    let mut conftests = BTreeMap::new();
    for candidate in candidates.values() {
        check_impact_cancellation(cancellation)?;
        if let Some(directory) = path_of(candidate.node).and_then(conftest_directory) {
            insert_candidate(&mut conftests, directory, candidate.clone());
        }
    }
    for node in deleted_nodes {
        check_impact_cancellation(cancellation)?;
        if let Some(directory) = path_of(node).and_then(conftest_directory) {
            insert_candidate(&mut conftests, directory, changed_candidate(node));
        }
    }
    let mut origins = 0;
    let mut path_steps = 0;
    let mut without_path = BTreeSet::new();
    for (&path, &node) in &files.tests {
        check_impact_cancellation(cancellation)?;
        let id = node.id.as_str();
        let applied: Vec<_> = ancestor_directories(path)
            .filter_map(|directory| conftests.get(directory))
            .collect();
        if applied.is_empty() {
            continue;
        }
        let test_origins = applied
            .iter()
            .map(|conftest| conftest.origins.len())
            .sum::<usize>();
        if origins + test_origins > MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS {
            without_path.insert(path);
            continue;
        }
        origins += test_origins;
        let applied = applied.into_iter().map(|conftest| Candidate {
            node,
            via_conftest: true,
            ..conftest.clone()
        });
        let merged = applied
            .chain(candidates.get(id).cloned())
            .reduce(|mut kept, other| {
                merge_candidate(&mut kept, other);
                kept
            });
        let Some(candidate) = merged else { continue };
        if candidate.via_conftest {
            if path_steps + candidate.path.len() > MAX_IMPACT_MATERIALIZED_PATH_STEPS {
                without_path.insert(path);
                continue;
            }
            path_steps += candidate.path.len();
        }
        candidates.insert(id, candidate);
    }
    Ok(without_path)
}

/// 変更された conftest.py のディレクトリ。移動は元と先の両方を含む。
fn changed_conftest_directories<'a>(
    mappings: &'a [ChangedNodeMapping],
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeSet<&'a str>> {
    let mut directories = BTreeSet::new();
    for mapping in mappings {
        check_impact_cancellation(cancellation)?;
        let paths = [
            deleted_path(&mapping.change),
            mapping.change.new_path.as_deref(),
        ];
        directories.extend(paths.into_iter().flatten().filter_map(conftest_directory));
    }
    Ok(directories)
}

fn is_worktree_change(change: &GitChange) -> bool {
    change.sources.iter().any(|source| source == "worktree")
}

// Git の差分は基準→HEAD と HEAD→作業ツリーの二段階。後者で削除された
// 追加先や、逆に作業ツリーに復活したパスも最終状態に合わせる。
fn removed_test_paths<'a>(
    mappings: &'a [ChangedNodeMapping],
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeSet<&'a str>> {
    let mut removed = BTreeSet::new();
    for worktree in [false, true] {
        let mut present = BTreeSet::new();
        for mapping in mappings {
            check_impact_cancellation(cancellation)?;
            let change = &mapping.change;
            if is_worktree_change(change) != worktree {
                continue;
            }
            removed.extend(deleted_path(change));
            if !matches!(change.status.as_str(), "D" | "deleted") {
                present.extend(change.new_path.as_deref());
            }
        }
        removed.retain(|path| !present.contains(path));
    }
    Ok(removed)
}

/// 選択時に名前を引くパッケージのノード ID。
fn package_id(node: &NodeRecord) -> Option<&str> {
    property(node, "package_id")
}

/// `graph` 上の影響から [`select_affected_tests`] が選ぶときに読む行を足す。
/// 影響の探索は `roots` のノードから始まり、たどる辺があれば `index` がある。
/// 選び方を変えるときは、ここで読む行も合わせる。
pub(crate) fn add_test_records(
    source: &QueryGraphSource<'_>,
    index: Option<&EdgeIndex>,
    graph: &mut GraphSnapshot,
    roots: &[String],
    mappings: &[ChangedNodeMapping],
    cancellation: &CancellationToken,
) -> anyhow::Result<()> {
    // `graph` は、名前の候補になっただけのノードも含む。
    let ends = graph.edges.iter();
    let ends = ends.flat_map(|edge| [&edge.source, &edge.target]);
    let reached = roots.iter().chain(ends).collect::<HashSet<_>>();
    let reached = reached.into_iter().cloned().collect::<HashSet<_>>();
    if reached.is_empty() && mappings.is_empty() {
        return Ok(());
    }
    if let Some(index) = index {
        add_test_edges(source, index, graph, &reached, mappings, cancellation)?;
    }
    add_test_runner_imports(source, graph, &reached)?;
    add_cargo_packages(source, index, graph, &reached, mappings)?;
    add_pytest_files(source, graph, &reached, mappings, cancellation)?;
    let packages = graph.nodes.iter().filter_map(package_id);
    let packages = packages.map(str::to_owned).collect::<BTreeSet<_>>();
    source.add_nodes(graph, packages.iter().map(String::as_str))
}

fn reached_nodes<'a>(
    graph: &'a GraphSnapshot,
    reached: &HashSet<String>,
) -> impl Iterator<Item = &'a NodeRecord> {
    let nodes = graph.nodes.iter();
    nodes.filter(|node| reached.contains(&node.id))
}

fn add_test_edges(
    source: &QueryGraphSource<'_>,
    index: &EdgeIndex,
    graph: &mut GraphSnapshot,
    reached: &HashSet<String>,
    mappings: &[ChangedNodeMapping],
    cancellation: &CancellationToken,
) -> anyhow::Result<()> {
    let edges_from = |kind: Option<&str>, follows: fn(&EdgeAxes) -> bool| {
        let sources =
            reached_nodes(graph, reached).filter(|node| kind.is_none_or(|kind| node.kind == kind));
        let one_step = EdgeReach {
            depth: Some(1),
            ..EdgeReach::default()
        };
        index.reachable(sources.map(|node| node.id.as_str()), one_step, follows)
    };
    let mut edges = edges_from(None, |axes| axes.environment == TEST_ENVIRONMENT);
    // One edge shows that its source is a test.
    let mut test_sources = BTreeSet::new();
    edges.retain(|&edge| test_sources.insert(index.source(edge)));
    if !removed_test_paths(mappings, cancellation)?.is_empty() {
        edges.extend(edges_from(Some(BUILD_UNIT), |axes| axes.kind == CONTAINS));
    }
    source.add_edges(graph, index, &edges)
}

/// 影響を受けたファイルやシンボルが、テストランナーを import するファイルのものかを決める行を足す。
fn add_test_runner_imports(
    source: &QueryGraphSource<'_>,
    graph: &mut GraphSnapshot,
    reached: &HashSet<String>,
) -> anyhow::Result<()> {
    if !reached_nodes(graph, reached)
        .filter_map(path_of)
        .any(may_be_test_by_import)
    {
        return Ok(());
    }
    let mut sites = source.sites_naming(&WEB_TEST_RUNNERS)?;
    sites.retain(imports_test_runner);
    source.add_nodes(
        graph,
        sites
            .iter()
            .map(|site| site.source.as_str())
            .collect::<BTreeSet<_>>(),
    )?;
    graph.sites = sites;
    Ok(())
}

/// Rust のテストが、同じ名前のパッケージのどれのものかを決める行を足す。テストのノードを含む
/// build_unit とパッケージ、ディレクトリの近いパッケージ、読み飛ばした Cargo.toml がこれに当たる。
fn add_cargo_packages(
    source: &QueryGraphSource<'_>,
    index: Option<&EdgeIndex>,
    graph: &mut GraphSnapshot,
    reached: &HashSet<String>,
    mappings: &[ChangedNodeMapping],
) -> anyhow::Result<()> {
    let is_rust = |node: &&NodeRecord| {
        property(node, "language").unwrap_or_else(|| path_language(path_of(node))) == "rust"
    };
    let rust_nodes = reached_nodes(graph, reached)
        .filter(is_rust)
        .map(|node| node.id.as_str())
        .collect::<Vec<_>>();
    let changes_rust = mappings
        .iter()
        .any(|mapping| path_language(mapping.change.new_path.as_deref()) == "rust");
    if rust_nodes.is_empty() && !changes_rust {
        return Ok(());
    }
    if let Some(index) = index {
        let containers = EdgeReach {
            reverse: true,
            depth: Some(2),
            ..EdgeReach::default()
        };
        let edges = index.reachable(rust_nodes, containers, |axes| axes.kind == CONTAINS);
        source.add_edges(graph, index, &edges)?;
    }
    let mut packages = source.nodes_of_kinds(&PACKAGE_KINDS)?;
    packages.retain(|package| property(package, "ecosystem") == Some("cargo"));
    merge_nodes(graph, packages);
    source.add_file_coverage(graph)
}

/// 影響または変更のあったファイルと、conftest.py の適用範囲について、[`pytest_files`] が
/// 全体と同じ答えを返すための行を足す。
fn add_pytest_files(
    source: &QueryGraphSource<'_>,
    graph: &mut GraphSnapshot,
    reached: &HashSet<String>,
    mappings: &[ChangedNodeMapping],
    cancellation: &CancellationToken,
) -> anyhow::Result<()> {
    let changed = mappings
        .iter()
        .filter_map(|mapping| mapping.change.new_path.as_deref());
    let paths = reached_nodes(graph, reached)
        .filter_map(path_of)
        .chain(changed)
        .filter(|path| path.ends_with(".py"))
        .collect::<BTreeSet<_>>();
    let mut directories = changed_conftest_directories(mappings, cancellation)?;
    directories.extend(paths.iter().filter_map(|path| conftest_directory(path)));
    if paths.is_empty() && directories.is_empty() {
        return Ok(());
    }
    let mut files = source.nodes_of_kinds(&["file"])?;
    files.retain(|file| {
        path_of(file).is_some_and(|path| {
            path.ends_with(".py") && (paths.contains(path) || is_below_any(path, &directories))
        }) && test_match_reason(file, false).is_some()
    });
    // 名前でテストと決まらないファイルだけ、宣言と、読んだかどうかを調べる。
    let undecided = files
        .iter()
        .filter_map(path_of)
        .filter(|path| !pytest_file_name(path))
        .collect::<BTreeSet<_>>();
    let declarations = source.nodes_naming(&undecided, |node| {
        may_declare_python_test(node) && path_of(node).is_some_and(|path| undecided.contains(path))
    })?;
    if !undecided.is_empty() {
        source.add_file_coverage(graph)?;
    }
    files.extend(declarations);
    merge_nodes(graph, files);
    Ok(())
}

/// テストランナーを import しているためにテストとみなすファイル。
fn runner_import_files<'a>(
    snapshot: &'a GraphSnapshot,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<BTreeSet<&'a str>> {
    let mut importers = HashSet::new();
    for site in &snapshot.sites {
        check_impact_cancellation(cancellation)?;
        if imports_test_runner(site) {
            importers.insert(site.source.as_str());
        }
    }
    if importers.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut files = BTreeSet::new();
    for node in &snapshot.nodes {
        check_impact_cancellation(cancellation)?;
        if importers.contains(node.id.as_str()) {
            files.extend(path_of(node).filter(|path| may_be_test_by_import(path)));
        }
    }
    Ok(files)
}

/// 同じノードへの複数経路は最短を残し、到達元はすべて保持する。
pub fn select_affected_tests(
    snapshot: &GraphSnapshot,
    impact: TestImpact<'_>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<AffectedTestsResult> {
    check_impact_cancellation(cancellation)?;
    let mut candidates = collect_candidates(snapshot, impact, cancellation)?;
    let mut pytest = pytest_files(snapshot, cancellation)?;
    let (complete, mappings, deleted_nodes) = match impact {
        TestImpact::Selector(result) => (result.complete, result.mappings.as_slice(), &[][..]),
        TestImpact::ChangedSet(result) => (result.complete, result.mappings.as_slice(), &[][..]),
        TestImpact::Deleted(result) => (true, &[][..], result.deleted_nodes.as_slice()),
    };
    let deleted: BTreeSet<_> = deleted_nodes.iter().map(|node| &node.id).collect();
    pytest.tests.retain(|_, node| !deleted.contains(&node.id));
    let without_path = apply_conftests(&mut candidates, deleted_nodes, &pytest, cancellation)?;
    // コミットしていない編集はスキャンのあとかもしれない。テストを足した場合に備えて残す。
    for mapping in mappings {
        check_impact_cancellation(cancellation)?;
        if is_worktree_change(&mapping.change)
            && let Some(path) = mapping.change.new_path.as_deref()
        {
            pytest.helpers.remove(path);
        }
    }
    let removed = removed_test_paths(mappings, cancellation)?;
    let mut go_test_files = BTreeMap::new();
    let runner_import_files = runner_import_files(snapshot, cancellation)?;
    let mut packages = BTreeMap::new();
    // パッケージのノードがない `Cargo.toml` (読み飛ばした、[workspace] だけ、スキャンの後に
    // 足した) は None のまま残り、上のパッケージを引かせない。消した `Cargo.toml` は使わない。
    let mut cargo_packages: BTreeMap<_, _> = snapshot
        .file_coverage
        .iter()
        .map(|file| file.path.as_str())
        .chain(
            mappings
                .iter()
                .filter_map(|mapping| mapping.change.new_path.as_deref()),
        )
        .filter(|path| path.rsplit('/').next() == Some("Cargo.toml") && !removed.contains(*path))
        .map(|path| (parent_directory(path), None))
        .collect();
    for node in &snapshot.nodes {
        check_impact_cancellation(cancellation)?;
        if PACKAGE_KINDS.contains(&node.kind.as_str()) {
            packages.insert(node.id.as_str(), node);
            if property(node, "ecosystem") == Some("cargo")
                && let Some(manifest_path) = property(node, "manifest_path")
                && !removed.contains(manifest_path)
            {
                // ノードの ID、locator、ディレクトリのどれからも引けるようにする。
                for key in [&node.id, &node.locator, parent_directory(manifest_path)] {
                    let package = CargoPackage {
                        name: property(node, "name"),
                        manifest_path,
                    };
                    cargo_packages.insert(key, Some(package));
                }
            }
        }
        if !removed.is_empty()
            && node.kind == "file"
            && let Some(path) = path_of(node)
            && path.ends_with("_test.go")
        {
            go_test_files.insert(node.id.as_str(), !removed.contains(path));
        }
    }
    let mut test_sources = BTreeSet::new();
    let mut go_unit_has_tests = BTreeMap::new();
    let mut containers = BTreeMap::new();
    for edge in &snapshot.edges {
        check_impact_cancellation(cancellation)?;
        if edge.environment == TEST_ENVIRONMENT && candidates.contains_key(edge.source.as_str()) {
            test_sources.insert(edge.source.as_str());
        }
        if edge.kind == CONTAINS
            && (candidates.contains_key(edge.target.as_str())
                || cargo_packages.contains_key(edge.source.as_str()))
        {
            containers.insert(edge.target.as_str(), edge.source.as_str());
        }
        // Go のテスト用 build_unit は自身にパスを持たず、通常のソースも含む。
        // 収録済みのテストがすべて消えた場合だけ、この単位の実行候補を外す。
        if edge.kind == CONTAINS
            && let Some(&present) = go_test_files.get(edge.target.as_str())
        {
            *go_unit_has_tests.entry(edge.source.as_str()).or_default() |= present;
        }
    }
    let mut tests = BTreeMap::new();
    let mut files = BTreeSet::new();
    let mut hints = BTreeSet::new();
    let mut reached_support = Vec::new();
    for (id, candidate) in candidates {
        check_impact_cancellation(cancellation)?;
        let node = candidate.node;
        if let Some(path) = path_of(node)
            && (pytest.helpers.contains(path) || conftest_directory(path).is_some())
        {
            reached_support.push(path);
            continue;
        }
        let Some(match_reason) = test_match_reason(node, test_sources.contains(id)).or_else(|| {
            runner_import_files
                .contains(path_of(node)?)
                .then_some(TestMatchReason::TestRunnerImport)
        }) else {
            continue;
        };
        let match_reason = if candidate.via_conftest {
            TestMatchReason::Conftest
        } else {
            match_reason
        };
        let path = path_of(node).filter(|p| RepositoryRelativePath::parse(p).is_ok());
        if path.is_some_and(|path| removed.contains(path))
            || (node.kind == BUILD_UNIT && go_unit_has_tests.get(id) == Some(&false))
        {
            continue;
        }
        let package = package_id(node).and_then(|id| packages.get(id));
        let package_name = property(node, "package_name")
            .or_else(|| property(node, "package"))
            .or_else(|| package.and_then(|p| property(p, "name")))
            .map(str::to_owned);
        let workspace = property(node, "workspace_path")
            .or_else(|| property(node, "workspace"))
            .or_else(|| package.and_then(|p| property(p, "workspace_path")))
            .map(str::to_owned);
        let test = AffectedTest {
            node_id: id.to_owned(),
            language: property(node, "language")
                .unwrap_or_else(|| path_language(path))
                .to_owned(),
            package_name,
            workspace,
            file_path: path.map(str::to_owned),
            match_reason,
            depth: candidate_depth(&candidate),
            changed_node_id: candidate.changed.to_owned(),
            dependency_path: candidate.path.to_vec(),
            reached_from: candidate.origins.into_iter().map(str::to_owned).collect(),
        };
        files.extend(test.file_path.clone());
        // ターゲットの `path` はパッケージの外を指せるので、含む側のノードをディレクトリより先に見る。
        // パッケージは build_unit を、build_unit はそのファイルとモジュールを含む。
        let cargo_package = std::iter::successors(containers.get(id), |id| containers.get(*id))
            .take(2)
            .copied()
            .chain(property(node, "package_locator"))
            .find_map(|key| cargo_packages.get(key).copied().flatten())
            .or_else(|| closest_cargo_package(&cargo_packages, path?));
        hints.extend(hint(
            Some(node),
            &test.language,
            path,
            test.package_name.as_deref(),
            test.workspace.as_deref(),
            cargo_package,
        ));
        tests.insert((test.depth, id), test);
    }
    let mut unmapped = BTreeSet::new();
    // グラフにない conftest.py の変更は候補にならないため、適用範囲のテストをここで足す。
    let mut directories = changed_conftest_directories(mappings, cancellation)?;
    if let TestImpact::Deleted(result) = impact {
        let paths = result.unmapped_paths.iter();
        directories.extend(paths.filter_map(|path| conftest_directory(path)));
    }
    for (&path, &node) in &pytest.tests {
        check_impact_cancellation(cancellation)?;
        if (without_path.contains(path) || is_below_any(path, &directories))
            && !removed.contains(path)
            && RepositoryRelativePath::parse(path).is_ok()
            && files.insert(path.to_owned())
        {
            unmapped.insert(path.to_owned());
            hints.extend(hint(Some(node), "python", Some(path), None, None, None));
        }
    }
    // 新規テストはまだスナップショットにないことがある。削除や移動元は選ばない。
    for mapping in mappings {
        check_impact_cancellation(cancellation)?;
        let Some(path) = mapping.change.new_path.as_deref() else {
            continue;
        };
        if matches!(mapping.change.status.as_str(), "deleted" | "D")
            || removed.contains(path)
            || files.contains(path)
            || !test_path(path)
            // スキャンしていない __init__.py は、ふつう空なので選ばない。
            || file_name(path) == "__init__.py"
            || pytest.helpers.contains(path)
            || RepositoryRelativePath::parse(path).is_err()
        {
            continue;
        }
        let language = path_language(Some(path));
        if language != "unknown" {
            files.insert(path.to_owned());
            unmapped.insert(path.to_owned());
            let cargo_package = closest_cargo_package(&cargo_packages, path);
            hints.extend(hint(None, language, Some(path), None, None, cargo_package));
        }
    }
    // 単独では実行できないファイルも、使う側のテストに届かないことがあるため、手がかりとして残す。
    // conftest.py は、適用範囲のテストを選べたら要らない。
    let tested_directories: BTreeSet<_> = files
        .iter()
        .filter(|path| path.ends_with(".py"))
        .flat_map(|path| ancestor_directories(path))
        .collect();
    let changed_paths = mappings
        .iter()
        .filter_map(|mapping| mapping.change.new_path.as_deref());
    let support: Vec<_> = reached_support
        .into_iter()
        .chain(changed_paths)
        .filter(|path| {
            let kept = match conftest_directory(path) {
                Some(directory) => !tested_directories.contains(directory),
                None => pytest.helpers.contains(path),
            };
            kept && !removed.contains(path) && RepositoryRelativePath::parse(path).is_ok()
        })
        .map(str::to_owned)
        .collect();
    files.extend(support.iter().cloned());
    unmapped.extend(support);
    check_impact_cancellation(cancellation)?;
    Ok(AffectedTestsResult {
        scan_id: snapshot.scan.id.clone(),
        complete,
        tests: tests.into_values().collect(),
        file_paths: files.into_iter().collect(),
        unmapped_test_files: unmapped.into_iter().collect(),
        run_hints: hints.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use depgraph_store::FileCoverageRecord;

    use super::*;
    use crate::{
        ImpactFilters, deleted_code_impact, deleted_code_impact_between, impact,
        impact::tests::{edge, git_change, graph, lock_impact_counters, node},
        impact_paths_set,
    };
    use serde_json::json;

    fn cargo_package(name: &str, manifest_path: &str) -> NodeRecord {
        NodeRecord {
            properties: json!({
                "ecosystem": "cargo", "name": name, "manifest_path": manifest_path
            }),
            ..node(manifest_path, "package_instance", None)
        }
    }

    fn fixture() -> GraphSnapshot {
        let mut graph = graph();
        graph.evidence.clear();
        graph.nodes = [
            ("core", "file", json!({"path":"src/lib.rs"})),
            ("helper", "file", json!({"path":"src/helper.ts"})),
            ("go", "file", json!({"path":"pkg/api_test.go","package_name":"api_test","package_path":"example.com/api","test":true})),
            ("xtest", "build_unit", json!({"language":"go","package_path":"example.com/api","variant":"xtest"})),
            ("lib", "build_unit", json!({"language":"rust","target_kind":"lib","test":true,"src_path":"src/lib.rs","package":"a"})),
            ("bin", "build_unit", json!({"language":"rust","target_kind":"bin","test":true,"src_path":"src/main.rs","package":"a"})),
            ("rust", "build_unit", json!({"language":"rust","target_kind":"test","test":true,"target_name":"smoke","src_path":"crates/a/tests/smoke.rs","package":"a"})),
            ("unit", "symbol", json!({"language":"rust","source_path":"src/unit.rs","test":true,"package":"a"})),
            ("web", "file", json!({"path":"app/view.spec.tsx","package_id":"package"})),
            ("package","package_instance",json!({"name":"view","workspace_path":"app"})),
            ("python", "file", json!({"path":"test_view.py"})),
            ("environment", "file", json!({"path":"suite.js"})),
        ].map(|(id, kind, properties)| NodeRecord { properties, ..node(id, kind, None) }).to_vec();
        graph.edges = [
            "go",
            "xtest",
            "lib",
            "bin",
            "rust",
            "unit",
            "helper",
            "environment",
        ]
        .map(|id| edge(id, id, "core", "prod"))
        .to_vec();
        graph.edges.last_mut().unwrap().environment = "test".into();
        graph.edges.push(edge("web", "web", "helper", "prod"));
        graph.edges.push(edge("python", "python", "helper", "prod"));
        graph
    }

    #[test]
    fn conventions_are_based_on_components_and_file_names() {
        let matches = |p| test_match_reason(&node("id", "file", Some(p)), false).is_some();
        assert!(matches("tests/api.rs"));
        assert!(matches("pkg/tests/cli.rs"));
        assert!(matches("app/__tests__/render.ts"));
        assert!(matches("app/api.test.js"));
        assert!(matches("test_view.py"));
        assert!(matches("view_test.py"));
        assert!(!matches("contests/api.rs"));
        assert!(!matches("test_helpers.rs"));
        assert!(!matches("my.test.dir/production.ts"));
    }

    #[test]
    fn default_file_names_of_test_runners_are_tests() {
        let matches = |p| test_match_reason(&node("id", "file", Some(p)), false).is_some();
        for path in [
            "src/b-test.js",
            "src/test-d.mjs",
            "src/test.js",
            "src/spec.tsx",
            "src/e_spec.ts",
            "src/f.cy.jsx",
            "src/g.test-d.ts",
            "src/h.spec-d.mts",
            "app/shop/tests.py",
        ] {
            assert!(matches(path), "{path}");
        }
        for path in [
            "src/b-test.py",
            "src/test-utils.tsx",
            "src/test-env.d.ts",
            "src/test-d.rs",
            "src/test.py",
            "src/tests.js",
            "src/latest.js",
            "src/contest.ts",
            "src/testing.js",
            "src/inspec.ts",
            "src/f.cy.json",
            "src/fancy.ts",
            "src/fixtures/test.js",
            "app/shop/mytests.py",
        ] {
            assert!(!matches(path), "{path}");
        }
    }

    #[test]
    fn files_that_import_a_test_runner_are_tests() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        for (kind, specifier, is_runner) in [
            ("import", "node:test", true),
            ("require", "node:test", true),
            ("dynamic_import", "node:test", true),
            ("import", "bun:test", true),
            ("import", "vitest", true),
            ("import", "@jest/globals", true),
            ("import", "@playwright/test", true),
            ("import", "vitest/config", false),
            ("import", "node:test/reporters", false),
            ("import", "test", false),
            ("type_import", "vitest", false),
            ("reexport", "@playwright/test", false),
        ] {
            let mut graph = fixture();
            graph.nodes = vec![node("core", "file", Some("src/lib.js"))];
            graph.edges.clear();
            for path in [
                "checks/lib.js",
                "playwright.config.ts",
                "fixtures/lib.js",
                "src/vitest.d.ts",
            ] {
                graph.nodes.push(node(path, "file", Some(path)));
                let symbol = format!("{path} initializer");
                graph.nodes.push(node(&symbol, "symbol", Some(path)));
                graph.edges.push(edge(&symbol, &symbol, "core", "web"));
                graph.sites.push(serde_json::from_value(json!({
                    "id": path, "source": path, "kind": kind, "specifier": specifier,
                    "profile_id": "web", "resolution_status": "external", "precision": "exact",
                    "condition": {}, "target_ids": [], "reason": null
                }))?);
            }
            let result = impact(
                &graph,
                "file:src/lib.js",
                None,
                ImpactFilters::new(None, vec![], vec![], 10, 10)?,
            )?;
            let selection = select_affected_tests(
                &graph,
                TestImpact::Selector(&result),
                &CancellationToken::new(),
            )?;
            let selected: Vec<_> = selection
                .tests
                .iter()
                .map(|test| (test.file_path.as_deref(), test.match_reason))
                .collect();
            let expected = [(Some("checks/lib.js"), TestMatchReason::TestRunnerImport)];
            assert_eq!(
                selected,
                expected[..usize::from(is_runner)],
                "{kind} {specifier}"
            );
        }
        Ok(())
    }

    #[test]
    fn go_test_variants_reached_through_production_files_select_the_package() -> anyhow::Result<()>
    {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        graph.nodes.clear();
        graph.edges.clear();
        graph.nodes.push(node("lib", "file", Some("pkg/lib.go")));
        for variant in ["normal", "internal_test", "external_test"] {
            graph.nodes.push(NodeRecord {
                properties: json!({"language":"go","package_path":"example.org/pkg","variant":variant}),
                ..node(variant, "build_unit", None)
            });
            let mut contains = edge(variant, variant, "lib", "go");
            contains.kind = "contains".into();
            graph.edges.push(contains);
        }
        let result = impact(
            &graph,
            "file:pkg/lib.go",
            None,
            ImpactFilters::new(None, vec![], vec![], 10, 10)?,
        )?;
        assert_eq!(
            result
                .impacts
                .iter()
                .filter(|item| item.node.kind == "build_unit")
                .count(),
            3
        );
        let selection = select_affected_tests(
            &graph,
            TestImpact::Selector(&result),
            &CancellationToken::new(),
        )?;
        assert_eq!(
            selection
                .tests
                .iter()
                .map(|test| (test.node_id.as_str(), test.match_reason))
                .collect::<Vec<_>>(),
            [
                ("external_test", TestMatchReason::TestTarget),
                ("internal_test", TestMatchReason::TestTarget)
            ]
        );
        assert_eq!(
            selection.run_hints,
            [TestRunHint::Go {
                package_path: "example.org/pkg".into()
            }]
        );
        Ok(())
    }

    #[test]
    fn go_unit_is_removed_only_when_its_last_test_is_gone() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        graph.nodes = vec![NodeRecord {
            properties: json!({"language":"go","variant":"internal_test","package_path":"example.org/pkg"}),
            ..node("unit", "build_unit", None)
        }];
        graph.edges.clear();
        for path in ["a_test.go", "b_test.go"] {
            graph.nodes.push(NodeRecord {
                properties: json!({"language":"go","path":path,"test":true}),
                ..node(path, "file", None)
            });
            let mut contains = edge(path, "unit", path, "go");
            contains.kind = "contains".into();
            graph.edges.push(contains);
        }
        let select = |paths: &[&str]| -> anyhow::Result<_> {
            let mut changes = crate::impact::paths_changed_set(paths, || false)?;
            for change in &mut changes.changes {
                change.status = "deleted".into();
                change.old_path = change.new_path.take();
            }
            let result = crate::impact::impact_changed_set(
                &graph,
                &changes,
                ImpactFilters::new(None, vec![], vec![], 10, 10)?,
            )?;
            Ok(select_affected_tests(
                &graph,
                TestImpact::ChangedSet(&result),
                &CancellationToken::new(),
            )?)
        };
        let one = select(&["a_test.go"])?;
        assert_eq!(one.tests.len(), 1);
        assert_eq!(one.tests[0].node_id, "unit");
        let none = select(&["a_test.go", "b_test.go"])?;
        assert!(none.tests.is_empty());
        assert!(none.file_paths.is_empty());
        assert!(none.run_hints.is_empty());
        Ok(())
    }

    #[test]
    fn a_cargo_hint_names_the_package_of_a_target_outside_its_directory() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        for manifest_path in ["Cargo.toml", "tools/app/Cargo.toml"] {
            graph.nodes.push(cargo_package("app", manifest_path));
        }
        let path = "shared/tests/smoke.rs";
        for (id, kind) in [
            ("smoke-unit", "build_unit"),
            ("smoke-root", "module"),
            ("smoke-file", "file"),
        ] {
            let mut target = node(id, kind, None);
            target.properties = if kind == "file" {
                json!({
                    "language": "rust", "path": path, "package": "root",
                    "package_locator": "Cargo.toml"
                })
            } else {
                json!({
                    "language": "rust", "target_kind": "test", "target_name": "smoke",
                    "source_path": path
                })
            };
            graph.nodes.push(target);
        }
        for (id, source, target) in [
            ("package-unit", "tools/app/Cargo.toml", "smoke-unit"),
            ("unit-root", "smoke-unit", "smoke-root"),
            ("unit-file", "smoke-unit", "smoke-file"),
        ] {
            let mut contains = edge(id, source, target, "prod");
            contains.kind = "contains".into();
            graph.edges.push(contains);
        }
        let result = impact_paths_set(
            &graph,
            [path],
            ImpactFilters::new(None, vec![], vec![], 20, 20)?,
        )?;
        let selection = select_affected_tests(
            &graph,
            TestImpact::ChangedSet(&result),
            &CancellationToken::new(),
        )?;
        let tests: BTreeSet<_> = selection
            .tests
            .iter()
            .map(|test| test.node_id.as_str())
            .collect();
        assert!(tests.is_superset(&BTreeSet::from(["smoke-unit", "smoke-root", "smoke-file"])));
        assert_eq!(
            selection.run_hints,
            [TestRunHint::Cargo {
                package: Some("app".into()),
                manifest_path: Some("tools/app/Cargo.toml".into()),
                integration_test: Some("smoke".into()),
            }]
        );
        Ok(())
    }

    #[test]
    fn a_new_test_module_runs_the_tests_of_its_package() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        graph
            .nodes
            .push(cargo_package("app", "tools/app/Cargo.toml"));
        for path in [
            "tools/app/src/tests/mod.rs",
            "tools/app/tests/common/mod.rs",
        ] {
            let result = impact_paths_set(
                &graph,
                [path],
                ImpactFilters::new(None, vec![], vec![], 20, 20)?,
            )?;
            let selection = select_affected_tests(
                &graph,
                TestImpact::ChangedSet(&result),
                &CancellationToken::new(),
            )?;
            assert_eq!(selection.unmapped_test_files, [path]);
            assert_eq!(
                selection.run_hints,
                [TestRunHint::Cargo {
                    package: Some("app".into()),
                    manifest_path: Some("tools/app/Cargo.toml".into()),
                    integration_test: None,
                }],
                "{path}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_new_test_belongs_to_the_closest_manifest_that_still_exists() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        graph.nodes.push(cargo_package("root", "Cargo.toml"));
        graph
            .nodes
            .push(cargo_package("app", "tools/app/Cargo.toml"));
        // `[workspace]` だけのファイルも、読み終えたファイルとして記録される。
        graph.file_coverage = vec![serde_json::from_value(json!({
            "adapter": "rust", "path": "tools/workspace/Cargo.toml", "discovered_sites": 0,
            "emitted_sites": 0, "skipped_sites": 0, "skipped": false, "reason": null
        }))?];
        let hints = |directory: &str, manifest_deleted: bool| -> anyhow::Result<_> {
            let tests = ["src/tests/mod.rs", "tests/smoke.rs"].map(|p| format!("{directory}/{p}"));
            let added = ["Cargo.toml", "tools/new/Cargo.toml"].map(str::to_owned);
            let mut changes =
                crate::impact::paths_changed_set(added.iter().chain(&tests), || false)?;
            if manifest_deleted {
                let manifest = format!("{directory}/Cargo.toml");
                changes.changes.push(git_change("deleted", &manifest));
            }
            let result = crate::impact::impact_changed_set(
                &graph,
                &changes,
                ImpactFilters::new(None, vec![], vec![], 20, 20)?,
            )?;
            let selection = select_affected_tests(
                &graph,
                TestImpact::ChangedSet(&result),
                &CancellationToken::new(),
            )?;
            assert_eq!(selection.unmapped_test_files, tests);
            Ok(selection.run_hints)
        };
        let of_package = |name: &str, manifest_path: &str| {
            [None, Some("smoke".to_owned())].map(|integration_test| TestRunHint::Cargo {
                package: Some(name.to_owned()),
                manifest_path: Some(manifest_path.to_owned()),
                integration_test,
            })
        };
        let of_unknown_package = [TestRunHint::Cargo {
            package: None,
            manifest_path: None,
            integration_test: Some("smoke".into()),
        }];
        assert_eq!(hints("tools/new", false)?, of_unknown_package);
        assert_eq!(hints("tools/workspace", false)?, of_unknown_package);
        assert_eq!(
            hints("tools/app", false)?,
            of_package("app", "tools/app/Cargo.toml")
        );
        for directory in ["tools/new", "tools/app"] {
            assert_eq!(hints(directory, true)?, of_package("root", "Cargo.toml"));
        }
        Ok(())
    }

    #[test]
    fn a_scanned_test_does_not_name_the_deleted_manifest_of_its_package() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let path = "tools/app/src/tests/mod.rs";
        let manifest = "tools/app/Cargo.toml";
        let mut graph = fixture();
        graph.nodes.push(cargo_package("root", "Cargo.toml"));
        graph.nodes.push(cargo_package("app", manifest));
        graph.nodes.push(NodeRecord {
            properties: json!({"language": "rust", "path": path, "package_locator": manifest}),
            ..node("module", "file", None)
        });
        let mut contains = edge("package-module", manifest, "module", "prod");
        contains.kind = "contains".into();
        graph.edges.push(contains);
        for (deleted, name, manifest_path) in [
            (None, "app", manifest),
            (Some(manifest), "root", "Cargo.toml"),
        ] {
            let mut changes = crate::impact::paths_changed_set([path], || false)?;
            changes
                .changes
                .extend(deleted.map(|manifest| git_change("deleted", manifest)));
            let result = crate::impact::impact_changed_set(
                &graph,
                &changes,
                ImpactFilters::new(None, vec![], vec![], 20, 20)?,
            )?;
            let selection = select_affected_tests(
                &graph,
                TestImpact::ChangedSet(&result),
                &CancellationToken::new(),
            )?;
            assert!(selection.tests.iter().any(|test| test.node_id == "module"));
            assert_eq!(
                selection.run_hints,
                [TestRunHint::Cargo {
                    package: Some(name.into()),
                    manifest_path: Some(manifest_path.into()),
                    integration_test: None,
                }]
            );
        }
        Ok(())
    }

    #[test]
    fn a_test_of_a_skipped_package_has_no_manifest_of_the_package_above() {
        let root = CargoPackage {
            name: Some("root"),
            manifest_path: "Cargo.toml",
        };
        let packages = BTreeMap::from([(REPOSITORY_ROOT, Some(root)), ("tools/app", None)]);
        for (path, expected) in [
            ("tests/smoke.rs", Some("Cargo.toml")),
            ("tools/other/tests/smoke.rs", Some("Cargo.toml")),
            ("tools/app/tests/smoke.rs", None),
        ] {
            let package = closest_cargo_package(&packages, path);
            assert_eq!(package.map(|package| package.manifest_path), expected);
        }
    }

    #[test]
    fn cargo_hints_tell_packages_with_the_same_name_apart() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        for manifest_path in ["Cargo.toml", "tools/app/Cargo.toml"] {
            graph.nodes.push(cargo_package("app", manifest_path));
        }
        let result = impact_paths_set(
            &graph,
            ["tests/smoke.rs", "tools/app/tests/smoke.rs"],
            ImpactFilters::new(None, vec![], vec![], 20, 20)?,
        )?;
        let selection = select_affected_tests(
            &graph,
            TestImpact::ChangedSet(&result),
            &CancellationToken::new(),
        )?;
        let manifests: Vec<_> = selection
            .run_hints
            .into_iter()
            .filter_map(|hint| match hint {
                TestRunHint::Cargo { manifest_path, .. } => manifest_path,
                _ => None,
            })
            .collect();
        assert_eq!(manifests, ["Cargo.toml", "tools/app/Cargo.toml"]);
        Ok(())
    }

    #[test]
    fn cargo_unit_modules_do_not_create_integration_targets() {
        assert_eq!(integration_target("src/tests/mod.rs"), None);
        assert_eq!(integration_target("crates/a/src/net/tests/client.rs"), None);
        assert_eq!(integration_target("tests/smoke.rs"), Some("smoke"));
        assert_eq!(
            integration_target("crates/a/tests/api/main.rs"),
            Some("api")
        );
        assert_eq!(
            hint(
                None,
                "rust",
                Some("src/tests/mod.rs"),
                Some("a"),
                None,
                None
            ),
            Some(TestRunHint::Cargo {
                package: Some("a".into()),
                manifest_path: None,
                integration_test: None
            })
        );
    }

    #[test]
    fn test_directories_exclude_nested_fixtures_even_for_new_files() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = fixture();
        graph
            .nodes
            .push(node("fixture", "file", Some("test/fixtures/a.test.ts")));
        graph
            .edges
            .push(edge("fixture-edge", "fixture", "core", "prod"));
        graph.edges.last_mut().unwrap().environment = "test".into();
        let result = impact_paths_set(
            &graph,
            [
                "src/lib.rs",
                "test/fixtures/a.test.ts",
                "pkg/testdata/api_test.go",
                "tests/__fixtures__/test_api.py",
                "workers/web/test/page.test.ts",
                "test/api.py",
                "pkg/test/suite.js",
            ],
            ImpactFilters::new(None, vec![], vec![], 20, 20)?,
        )?;
        let selection = select_affected_tests(
            &graph,
            TestImpact::ChangedSet(&result),
            &CancellationToken::new(),
        )?;
        assert_eq!(
            selection.unmapped_test_files,
            [
                "pkg/test/suite.js",
                "test/api.py",
                "workers/web/test/page.test.ts"
            ]
        );
        assert!(!selection.tests.iter().any(|test| test.node_id == "fixture"));
        assert!(!selection.file_paths.iter().any(|path| fixture_path(path)));
        Ok(())
    }

    #[test]
    fn changed_tests_and_indirect_tests_have_stable_paths_and_hints() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let token = CancellationToken::new();
        let mut graph = fixture();
        let run = |graph: &GraphSnapshot| -> anyhow::Result<_> {
            let result = impact_paths_set(
                graph,
                ["src/lib.rs", "test_view.py", "test_view.py"],
                ImpactFilters::new(None, vec![], vec![], 20, 20)?,
            )?;
            assert!(result.impacts.iter().any(|item| item.node.id == "lib"));
            assert!(result.impacts.iter().any(|item| item.node.id == "bin"));
            Ok(select_affected_tests(
                graph,
                TestImpact::ChangedSet(&result),
                &token,
            )?)
        };
        let selected = run(&graph)?;
        assert!(selected.complete);
        assert_eq!(
            selected
                .tests
                .iter()
                .map(|t| (t.node_id.as_str(), t.depth, t.match_reason))
                .collect::<Vec<_>>(),
            [
                ("python", 0, TestMatchReason::TestPath),
                ("environment", 1, TestMatchReason::TestEnvironment),
                ("go", 1, TestMatchReason::TestProperty),
                ("rust", 1, TestMatchReason::TestTarget),
                ("unit", 1, TestMatchReason::TestProperty),
                ("xtest", 1, TestMatchReason::TestTarget),
                ("web", 2, TestMatchReason::TestPath)
            ]
        );
        let direct = &selected.tests[0];
        assert!(direct.dependency_path.is_empty());
        assert_eq!(direct.reached_from, ["src/lib.rs", "test_view.py"]);
        assert_eq!(direct.changed_node_id, "python");
        let web = &selected.tests[6];
        assert_eq!(web.language, "typescript");
        assert_eq!(web.reached_from, ["src/lib.rs"]);
        assert_eq!(web.package_name.as_deref(), Some("view"));
        assert_eq!(web.workspace.as_deref(), Some("app"));
        assert_eq!(
            web.dependency_path
                .iter()
                .map(|step| step.edge.target.as_str())
                .collect::<Vec<_>>(),
            ["helper", "core"]
        );
        assert_eq!(
            selected.file_paths,
            [
                "app/view.spec.tsx",
                "crates/a/tests/smoke.rs",
                "pkg/api_test.go",
                "src/unit.rs",
                "suite.js",
                "test_view.py"
            ]
        );
        assert_eq!(
            selected.run_hints,
            [
                TestRunHint::Cargo {
                    package: Some("a".into()),
                    manifest_path: None,
                    integration_test: None
                },
                TestRunHint::Cargo {
                    package: Some("a".into()),
                    manifest_path: None,
                    integration_test: Some("smoke".into())
                },
                TestRunHint::Go {
                    package_path: "example.com/api".into()
                },
                TestRunHint::Web {
                    workspace: None,
                    file_path: "suite.js".into()
                },
                TestRunHint::Web {
                    workspace: Some("app".into()),
                    file_path: "app/view.spec.tsx".into()
                },
                TestRunHint::Pytest {
                    file_path: "test_view.py".into()
                }
            ]
        );
        graph.nodes.reverse();
        graph.edges.reverse();
        assert_eq!(run(&graph)?, selected);
        assert_eq!(
            serde_json::from_slice::<AffectedTestsResult>(&serde_json::to_vec(&selected)?)?,
            selected
        );
        Ok(())
    }

    #[test]
    fn unrelated_direct_change_and_new_tests_are_not_lost() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let graph = fixture();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 20, 20)?;
        let mut changes = crate::impact::paths_changed_set(
            [
                "test_view.py",
                "src/new.test.ts",
                "tests/README.md",
                "old.spec.ts",
            ],
            || false,
        )?;
        let old = changes
            .changes
            .iter_mut()
            .find(|c| c.new_path.as_deref() == Some("old.spec.ts"))
            .expect("old path");
        old.status = "deleted".into();
        old.old_path = old.new_path.take();
        let result = impact(&graph, "file:src/lib.rs", Some(&changes), filters)?;
        assert!(!result.root_impacted);
        let selection = select_affected_tests(&graph, TestImpact::Selector(&result), &token)?;
        assert_eq!(selection.tests.len(), 1);
        assert_eq!(selection.tests[0].node_id, "python");
        assert_eq!(selection.tests[0].depth, 0);
        assert_eq!(selection.file_paths, ["src/new.test.ts", "test_view.py"]);
        assert_eq!(selection.unmapped_test_files, ["src/new.test.ts"]);
        assert_eq!(selection.run_hints.len(), 2);
        assert_eq!(
            selection.run_hints[0],
            TestRunHint::Web {
                workspace: None,
                file_path: "src/new.test.ts".into()
            }
        );
        Ok(())
    }

    #[test]
    fn selector_and_deleted_origins_preserve_only_surviving_tests() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let graph = fixture();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 20, 20)?;
        let direct = impact(&graph, "file:app/view.spec.tsx", None, filters.clone())?;
        let selected = select_affected_tests(&graph, TestImpact::Selector(&direct), &token)?;
        assert_eq!(selected.tests.len(), 1);
        assert_eq!(selected.tests[0].depth, 0);
        assert_eq!(selected.tests[0].reached_from, ["web"]);
        let mut target = graph.clone();
        target
            .nodes
            .retain(|n| !matches!(n.id.as_str(), "core" | "helper" | "go"));
        target.edges.clear();
        let result = deleted_code_impact_between(&graph, &target, &filters, &token)?;
        let selected = select_affected_tests(&graph, TestImpact::Deleted(&result), &token)?;
        assert_eq!(selected.tests.len(), 6);
        assert!(!selected.file_paths.contains(&"pkg/api_test.go".to_owned()));
        let web = selected
            .tests
            .iter()
            .find(|test| test.node_id == "web")
            .expect("web test");
        assert_eq!(web.depth, 1);
        assert_eq!(web.changed_node_id, "helper");
        assert_eq!(web.reached_from, ["core", "helper"]);
        token.cancel();
        assert!(matches!(
            select_affected_tests(&graph, TestImpact::Deleted(&result), &token),
            Err(DepgraphServiceError::Cancelled)
        ));
        Ok(())
    }

    fn python_file(path: &str) -> NodeRecord {
        // Python ワーカーは tests 以下のソースすべてに test を付ける。
        NodeRecord {
            properties: json!({
                "language": "python",
                "path": path,
                "test": path.starts_with("tests/"),
            }),
            ..node(path, "file", None)
        }
    }

    fn python_function(path: &str, name: &str) -> NodeRecord {
        NodeRecord {
            properties: json!({"language":"python","path":path,"symbol_kind":"function"}),
            display_name: name.into(),
            ..node(&format!("{path}#{name}"), "symbol", None)
        }
    }

    fn pytest_fixture() -> GraphSnapshot {
        let mut graph = graph();
        graph.evidence.clear();
        graph.nodes = [
            "app/db.py",
            "app/client.py",
            "conftest.py",
            "test_root.py",
            "tests/__init__.py",
            "tests/conftest.py",
            "tests/util.py",
            "tests/checks.py",
            "tests/test_db.py",
            "tests/api/conftest.py",
            "tests/api/client_test.py",
            "tests/apis/test_other.py",
        ]
        .map(python_file)
        .to_vec();
        graph.nodes.push(python_function(
            "tests/checks.py",
            "test_named_by_python_files",
        ));
        graph
            .nodes
            .push(python_function("tests/util.py", "make_database"));
        graph.edges = [
            ("tests/conftest.py", "app/db.py"),
            ("tests/api/conftest.py", "app/client.py"),
            ("tests/util.py", "app/client.py"),
            ("tests/api/client_test.py", "tests/util.py"),
        ]
        .map(|(source, target)| edge(source, source, target, "prod"))
        .to_vec();
        graph.file_coverage = graph
            .nodes
            .iter()
            .filter(|node| node.kind == "file")
            .map(|node| coverage(&node.id, false))
            .collect();
        graph
    }

    fn coverage(path: &str, skipped: bool) -> FileCoverageRecord {
        FileCoverageRecord {
            adapter: "python".into(),
            path: path.into(),
            discovered_sites: 0,
            emitted_sites: 0,
            skipped_sites: 0,
            skipped,
            reason: None,
        }
    }

    fn select_changes(
        graph: &GraphSnapshot,
        changes: &crate::GitChangedSet,
    ) -> anyhow::Result<AffectedTestsResult> {
        let filters = ImpactFilters::new(None, vec![], vec![], 1_000, 1_000)?;
        let result = crate::impact::impact_changed_set(graph, changes, filters)?;
        Ok(select_affected_tests(
            graph,
            TestImpact::ChangedSet(&result),
            &CancellationToken::new(),
        )?)
    }

    fn select_paths(graph: &GraphSnapshot, paths: &[&str]) -> anyhow::Result<AffectedTestsResult> {
        select_changes(graph, &crate::impact::paths_changed_set(paths, || false)?)
    }

    fn pytest_hints(paths: &[&str]) -> Vec<TestRunHint> {
        paths
            .iter()
            .map(|path| TestRunHint::Pytest {
                file_path: (*path).to_owned(),
            })
            .collect()
    }

    #[test]
    fn an_affected_conftest_selects_every_test_in_its_directory_tree() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        let selected = select_paths(&graph, &["app/db.py"])?;
        assert!(selected.complete);
        let expected = [
            "tests/api/client_test.py",
            "tests/apis/test_other.py",
            "tests/checks.py",
            "tests/test_db.py",
        ];
        assert_eq!(selected.file_paths, expected);
        assert_eq!(selected.run_hints, pytest_hints(&expected));
        assert!(selected.unmapped_test_files.is_empty());
        assert_eq!(selected.tests.len(), expected.len());
        for test in &selected.tests {
            assert_eq!(test.match_reason, TestMatchReason::Conftest);
            assert_eq!(test.depth, 2);
            assert_eq!(test.changed_node_id, "app/db.py");
            assert_eq!(test.reached_from, ["app/db.py"]);
            assert_eq!(
                test.dependency_path
                    .iter()
                    .map(|step| (step.edge.source.as_str(), step.edge.target.as_str()))
                    .collect::<Vec<_>>(),
                [("tests/conftest.py", "app/db.py")]
            );
        }
        graph.nodes.reverse();
        graph.edges.reverse();
        assert_eq!(select_paths(&graph, &["app/db.py"])?, selected);

        let nested = select_paths(&graph, &["tests/api/conftest.py"])?;
        assert_eq!(nested.file_paths, ["tests/api/client_test.py"]);
        assert_eq!(nested.tests[0].depth, 1);
        assert!(nested.tests[0].dependency_path.is_empty());

        // セレクターに関係なく、直接変更したテストと同じように選ぶ。
        let filters = ImpactFilters::new(None, vec![], vec![], 1_000, 1_000)?;
        let changes = crate::impact::paths_changed_set(["tests/api/conftest.py"], || false)?;
        let result = impact(&graph, "file:app/db.py", Some(&changes), filters)?;
        assert!(!result.root_impacted);
        let unrelated = select_affected_tests(
            &graph,
            TestImpact::Selector(&result),
            &CancellationToken::new(),
        )?;
        assert_eq!(unrelated.file_paths, ["tests/api/client_test.py"]);

        let root = select_paths(&graph, &["conftest.py"])?;
        assert_eq!(
            root.file_paths,
            [
                "test_root.py",
                "tests/api/client_test.py",
                "tests/apis/test_other.py",
                "tests/checks.py",
                "tests/test_db.py",
            ]
        );
        Ok(())
    }

    #[test]
    fn conftest_scope_merges_with_imports_and_other_conftests() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        let both = select_paths(&graph, &["app/db.py", "app/client.py"])?;
        let client = both
            .tests
            .iter()
            .find(|test| test.node_id == "tests/api/client_test.py")
            .expect("client test");
        // 近い conftest.py と import の経路は同じ長さなので、辺だけの経路が残る。
        assert_eq!(client.match_reason, TestMatchReason::TestProperty);
        assert_eq!(client.depth, 2);
        assert_eq!(client.changed_node_id, "app/client.py");
        assert_eq!(client.dependency_path.len(), 2);
        assert_eq!(client.reached_from, ["app/client.py", "app/db.py"]);

        let direct = select_paths(&graph, &["tests/conftest.py", "tests/test_db.py"])?;
        assert_eq!(direct.tests[0].node_id, "tests/test_db.py");
        assert_eq!(direct.tests[0].match_reason, TestMatchReason::TestProperty);
        assert_eq!(direct.tests[0].depth, 0);
        assert_eq!(
            direct.tests[0].reached_from,
            ["tests/conftest.py", "tests/test_db.py"]
        );

        // 別の conftest.py を import する conftest.py にも、その適用範囲がある。
        graph.nodes.push(python_file("other/conftest.py"));
        graph.nodes.push(python_file("other/test_shared.py"));
        graph
            .edges
            .push(edge("shared", "other/conftest.py", "conftest.py", "prod"));
        let shared = select_paths(&graph, &["conftest.py"])?;
        let other = shared
            .tests
            .iter()
            .find(|test| test.node_id == "other/test_shared.py")
            .expect("shared test");
        assert_eq!(other.depth, 1);
        graph
            .nodes
            .retain(|node| !matches!(node.id.as_str(), "tests/conftest.py"));
        graph
            .edges
            .push(edge("client", "other/conftest.py", "app/db.py", "prod"));
        let imported = select_paths(&graph, &["app/db.py"])?;
        assert_eq!(imported.file_paths, ["other/test_shared.py"]);
        Ok(())
    }

    #[test]
    fn python_support_files_are_not_runnable_tests() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let graph = pytest_fixture();
        let selected = select_paths(
            &graph,
            &[
                "tests/__init__.py",
                "tests/util.py",
                "tests/checks.py",
                "added/tests/__init__.py",
                "added/tests/conftest.py",
            ],
        )?;
        assert_eq!(
            selected.run_hints,
            pytest_hints(&["tests/api/client_test.py", "tests/checks.py"])
        );
        assert_eq!(
            selected.unmapped_test_files,
            [
                "added/tests/conftest.py",
                "tests/__init__.py",
                "tests/util.py"
            ]
        );
        for path in ["conftest.py", "tests/conftest.py"] {
            assert_eq!(test_match_reason(&python_file(path), true), None);
        }
        Ok(())
    }

    #[test]
    fn affected_support_files_are_reported_without_run_hints() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        // `from util import ...` が未解決でも、補助モジュールから気づける。
        graph.edges.retain(|edge| edge.target != "tests/util.py");
        for changed in ["tests/util.py", "app/client.py"] {
            let selected = select_paths(&graph, &[changed, "tests/test_db.py"])?;
            assert_eq!(selected.unmapped_test_files, ["tests/util.py"], "{changed}");
            assert!(selected.file_paths.contains(&"tests/util.py".to_owned()));
            assert!(!selected.run_hints.contains(&TestRunHint::Pytest {
                file_path: "tests/util.py".to_owned()
            }));
        }

        graph.nodes.push(python_file("tests/fixtures/conftest.py"));
        graph.nodes.push(python_file("empty/conftest.py"));
        let conftests = select_paths(
            &graph,
            &[
                "added/conftest.py",
                "empty/conftest.py",
                "new/conftest.py",
                "new/test_new.py",
                "tests/api/conftest.py",
                "tests/fixtures/conftest.py",
            ],
        )?;
        assert_eq!(
            conftests.unmapped_test_files,
            [
                "added/conftest.py",
                "empty/conftest.py",
                "new/test_new.py",
                "tests/fixtures/conftest.py"
            ]
        );
        assert_eq!(
            conftests.run_hints,
            pytest_hints(&["new/test_new.py", "tests/api/client_test.py"])
        );

        // 適用範囲のテストも削除されていれば、残った conftest.py を出す。
        let mut target = graph.clone();
        target.nodes.retain(|node| {
            !matches!(
                node.id.as_str(),
                "app/client.py" | "tests/api/client_test.py"
            )
        });
        let filters = ImpactFilters::new(None, vec![], vec![], 1_000, 1_000)?;
        let token = CancellationToken::new();
        let result = deleted_code_impact_between(&graph, &target, &filters, &token)?;
        let selected = select_affected_tests(&graph, TestImpact::Deleted(&result), &token)?;
        assert_eq!(
            selected.file_paths,
            ["tests/api/conftest.py", "tests/util.py"]
        );
        assert!(selected.run_hints.is_empty());
        Ok(())
    }

    #[test]
    fn tests_beyond_the_origin_limit_are_selected_without_paths() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        graph.edges.clear();
        let modules = (0..1_000)
            .map(|index| format!("app/m{index}.py"))
            .collect::<Vec<_>>();
        for module in &modules {
            graph.nodes.push(python_file(module));
            graph
                .edges
                .push(edge(module, "tests/api/conftest.py", module, "prod"));
        }
        let within_limit = MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS / modules.len();
        graph.nodes.extend(
            (0..within_limit).map(|index| python_file(&format!("tests/api/test_{index}.py"))),
        );
        let paths = modules.iter().map(String::as_str).collect::<Vec<_>>();
        let filters = ImpactFilters::new(None, vec![], vec![], 10_000, 10_000)?;
        let result = impact_paths_set(&graph, &paths, filters)?;
        let selected = select_affected_tests(
            &graph,
            TestImpact::ChangedSet(&result),
            &CancellationToken::new(),
        )?;
        assert_eq!(selected.tests.len(), within_limit);
        // client_test.py も適用範囲にある。
        assert_eq!(selected.unmapped_test_files.len(), 1);
        assert_eq!(selected.file_paths.len(), within_limit + 1);
        Ok(())
    }

    #[test]
    fn modules_that_may_have_tests_stay_selected() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        graph.nodes.push(python_file("tests/cases.py"));
        graph.file_coverage.push(coverage("tests/cases.py", false));
        graph
            .nodes
            .push(python_function("tests/__init__.py", "test_in_package"));
        graph.nodes.push(python_file("tests/util.pyi"));
        let mut class = python_function("tests/cases.py", "LoginCase");
        class.properties["symbol_kind"] = json!("class");
        graph.nodes.push(class);
        let mut changes = crate::impact::paths_changed_set(
            [
                "tests/__init__.py",
                "tests/cases.py",
                "tests/util.py",
                "tests/util.pyi",
            ],
            || false,
        )?;
        let committed = select_changes(&graph, &changes)?;
        assert_eq!(
            committed.run_hints,
            pytest_hints(&[
                "tests/__init__.py",
                "tests/api/client_test.py",
                "tests/cases.py",
            ])
        );
        for change in &mut changes.changes {
            change.sources = vec!["worktree".to_owned()];
        }
        let edited = select_changes(&graph, &changes)?;
        assert_eq!(
            edited.run_hints,
            pytest_hints(&[
                "tests/__init__.py",
                "tests/api/client_test.py",
                "tests/cases.py",
                "tests/util.py",
            ])
        );
        Ok(())
    }

    #[test]
    fn unreadable_modules_below_tests_stay_selected() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        graph.nodes.push(python_file("tests/unreadable.py"));
        graph.nodes.push(python_file("tests/not_scanned_yet.py"));
        graph
            .file_coverage
            .push(coverage("tests/unreadable.py", true));
        let files = ["tests/not_scanned_yet.py", "tests/unreadable.py"];
        for changed in [&files[..], &["tests/conftest.py"]] {
            let selected = select_paths(&graph, changed)?;
            for file in files {
                assert!(selected.file_paths.contains(&file.to_owned()), "{file}");
            }
            assert!(!selected.file_paths.contains(&"tests/util.py".to_owned()));
        }
        Ok(())
    }

    #[test]
    fn conftests_missing_from_the_graph_select_tests_without_paths() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        graph.nodes.retain(|node| !node.id.ends_with("conftest.py"));
        graph.edges.clear();
        let mut changes = crate::impact::paths_changed_set(
            ["tests/api/conftest.py", "tests/api/client_test.py"],
            || false,
        )?;
        let added = select_changes(&graph, &changes)?;
        assert_eq!(added.file_paths, ["tests/api/client_test.py"]);
        assert_eq!(added.tests.len(), 1);
        assert!(added.unmapped_test_files.is_empty());

        changes = crate::impact::paths_changed_set(["tests/api/conftest.py"], || false)?;
        changes.changes[0].status = "renamed".into();
        changes.changes[0].old_path = Some("conftest.py".into());
        let moved = select_changes(&graph, &changes)?;
        assert!(moved.tests.is_empty());
        assert_eq!(
            moved.unmapped_test_files,
            [
                "test_root.py",
                "tests/api/client_test.py",
                "tests/apis/test_other.py",
                "tests/checks.py",
                "tests/test_db.py",
            ]
        );
        assert_eq!(moved.file_paths, moved.unmapped_test_files);
        assert_eq!(moved.run_hints.len(), 5);

        changes.changes[0].status = "copied".into();
        let copied = select_changes(&graph, &changes)?;
        assert_eq!(copied.unmapped_test_files, ["tests/api/client_test.py"]);

        changes.changes[0].status = "deleted".into();
        changes.changes[0].old_path = changes.changes[0].new_path.take();
        let deleted = select_changes(&graph, &changes)?;
        assert_eq!(deleted.unmapped_test_files, ["tests/api/client_test.py"]);

        // 同じ変更で消えたテストと補助モジュールは、グラフに残っていても選ばない。
        let paths = [
            "tests/api/conftest.py",
            "tests/api/client_test.py",
            "tests/util.py",
        ];
        changes = crate::impact::paths_changed_set(paths, || false)?;
        for change in &mut changes.changes {
            change.status = "deleted".into();
            change.old_path = change.new_path.take();
        }
        let removed = select_changes(&graph, &changes)?;
        assert!(removed.file_paths.is_empty());
        Ok(())
    }

    #[test]
    fn deleted_conftests_select_surviving_tests_from_the_base_graph() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let graph = pytest_fixture();
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 1_000, 1_000)?;
        let mut target = graph.clone();
        target.nodes.retain(|node| {
            !matches!(
                node.id.as_str(),
                "tests/conftest.py" | "tests/test_db.py" | "tests/apis/test_other.py"
            )
        });
        target.edges.remove(0);
        let result = deleted_code_impact_between(&graph, &target, &filters, &token)?;
        let selected = select_affected_tests(&graph, TestImpact::Deleted(&result), &token)?;
        assert_eq!(
            selected.file_paths,
            ["tests/api/client_test.py", "tests/checks.py"]
        );
        assert_eq!(selected.tests.len(), 2);
        for test in &selected.tests {
            assert_eq!(test.match_reason, TestMatchReason::Conftest);
            assert_eq!(test.depth, 1);
            assert_eq!(test.reached_from, ["tests/conftest.py"]);
        }
        Ok(())
    }

    #[test]
    fn a_deleted_conftest_outside_the_graph_selects_surviving_tests() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        graph.nodes.retain(|node| node.id != "tests/conftest.py");
        graph.edges.remove(0);
        let token = CancellationToken::new();
        let filters = ImpactFilters::new(None, vec![], vec![], 1_000, 1_000)?;
        let paths = ["tests/conftest.py", "tests/test_db.py"];
        let result = deleted_code_impact(&graph, paths, &filters, &token)?;
        assert_eq!(result.unmapped_paths, ["tests/conftest.py"]);
        let selected = select_affected_tests(&graph, TestImpact::Deleted(&result), &token)?;
        let expected = [
            "tests/api/client_test.py",
            "tests/apis/test_other.py",
            "tests/checks.py",
        ];
        assert_eq!(selected.file_paths, expected);
        assert_eq!(selected.unmapped_test_files, expected);
        assert_eq!(selected.run_hints, pytest_hints(&expected));
        assert!(selected.tests.is_empty());
        Ok(())
    }

    #[test]
    fn conftest_selection_reports_incomplete_traversal_and_bounds_paths() -> anyhow::Result<()> {
        let _guard = lock_impact_counters();
        let mut graph = pytest_fixture();
        let token = CancellationToken::new();
        let limited = ImpactFilters::new(None, vec![], vec![], 1, 1_000)?;
        let result = impact_paths_set(&graph, ["app/db.py"], limited)?;
        let selected = select_affected_tests(&graph, TestImpact::ChangedSet(&result), &token)?;
        assert!(!selected.complete);
        assert!(selected.tests.is_empty());

        // 経路の長さとテストの数はどちらも上限内でも、積が上限を超える。
        let modules = (0..200)
            .map(|index| format!("chain/m{index}.py"))
            .collect::<Vec<_>>();
        for pair in modules.windows(2) {
            graph.edges.push(edge(&pair[0], &pair[0], &pair[1], "prod"));
        }
        graph
            .edges
            .push(edge("chain", "tests/conftest.py", &modules[0], "prod"));
        graph
            .nodes
            .extend(modules.iter().map(|path| python_file(path)));
        graph
            .nodes
            .extend((0..300).map(|index| python_file(&format!("tests/test_{index}.py"))));
        let bounded = select_paths(&graph, &["chain/m199.py"])?;
        assert!(bounded.complete);
        assert_eq!(
            bounded.tests.len(),
            MAX_IMPACT_MATERIALIZED_PATH_STEPS / 200
        );
        let tests_in_scope = 300 + 4;
        assert_eq!(
            bounded.tests.len() + bounded.unmapped_test_files.len(),
            tests_in_scope
        );
        assert_eq!(bounded.file_paths.len(), tests_in_scope);
        assert_eq!(bounded.run_hints.len(), tests_in_scope);

        // 上限に達したあとも、経路の要らないテストには到達元を付ける。
        graph.nodes.push(python_file("tests/z/conftest.py"));
        graph.nodes.push(python_file("tests/z/test_last.py"));
        let direct = select_paths(&graph, &["chain/m199.py", "tests/z/conftest.py"])?;
        let last = direct
            .tests
            .iter()
            .find(|test| test.node_id == "tests/z/test_last.py")
            .expect("test beside the changed conftest.py");
        assert_eq!(last.depth, 1);
        assert_eq!(last.reached_from, ["chain/m199.py", "tests/z/conftest.py"]);
        Ok(())
    }
}
