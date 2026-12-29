//! 逆方向の影響経路からテストを選ぶ。実行コマンドは生成しない。
use std::collections::{BTreeMap, BTreeSet};

use depgraph_store::NodeRecord;
use serde::{Deserialize, Serialize};

use crate::{
    CancellationToken, ChangedNodeMapping, ChangedSetImpactResult, DeletedImpactResult,
    DepgraphServiceError, DepgraphServiceResult, GraphSnapshot, ImpactResult,
    RepositoryRelativePath,
    analysis_plan::{REPOSITORY_ROOT, parent_directory},
    deleted_impact::deleted_path,
    query::PathStep,
    service_graph::check_impact_cancellation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestMatchReason {
    TestProperty,
    TestTarget,
    TestPath,
    TestEnvironment,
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
    /// 実際の依存経路の長さ。直接変更されたテストは 0。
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
    /// グラフのノードと対応しないため、経路を付けずにパス規約から選んだファイル。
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

fn test_path(path: &str) -> bool {
    if fixture_path(path) {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    path.split('/')
        .any(|part| matches!(part, "test" | "tests" | "__tests__"))
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.contains("_test.")
        || (name.starts_with("test_") && name.ends_with(".py"))
}

/// 環境による判定はテスト環境の辺の依存元だけに適用する。
pub fn test_match_reason(
    node: &NodeRecord,
    has_outgoing_test_edge: bool,
) -> Option<TestMatchReason> {
    let path = path_of(node);
    if path.is_some_and(fixture_path) {
        return None;
    }
    // Cargo の test は通常の lib / bin でも有効なため、ターゲット種別で判定する。
    if node.kind == "build_unit"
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

struct Candidate<'a> {
    node: &'a NodeRecord,
    changed: &'a str,
    path: &'a [PathStep],
    origins: BTreeSet<&'a str>,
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
                    },
                );
            }
            // セレクターを経由しない直接変更も、テストなら実行対象に残す。
            for node in &result.changed_nodes {
                check_impact_cancellation(cancellation)?;
                let changed = node.id.as_str();
                candidates.insert(
                    changed,
                    Candidate {
                        node,
                        changed,
                        path: &[],
                        origins: BTreeSet::from([changed]),
                    },
                );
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
                let candidate =
                    candidates
                        .entry(item.node.id.as_str())
                        .or_insert_with(|| Candidate {
                            node: &item.node,
                            changed,
                            path: &item.dependency_path,
                            origins: BTreeSet::new(),
                        });
                candidate.origins.insert(changed);
                if (item.dependency_path.len(), changed) < (candidate.path.len(), candidate.changed)
                {
                    candidate.path = &item.dependency_path;
                    candidate.changed = changed;
                }
            }
        }
    };
    Ok(candidates)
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
            if change.sources.iter().any(|source| source == "worktree") != worktree {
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

/// 同じノードへの複数経路は最短を残し、到達元はすべて保持する。
pub fn select_affected_tests(
    snapshot: &GraphSnapshot,
    impact: TestImpact<'_>,
    cancellation: &CancellationToken,
) -> DepgraphServiceResult<AffectedTestsResult> {
    check_impact_cancellation(cancellation)?;
    let candidates = collect_candidates(snapshot, impact, cancellation)?;
    let (complete, mappings) = match impact {
        TestImpact::Selector(result) => (result.complete, result.mappings.as_slice()),
        TestImpact::ChangedSet(result) => (result.complete, result.mappings.as_slice()),
        TestImpact::Deleted(_) => (true, &[][..]),
    };
    let removed = removed_test_paths(mappings, cancellation)?;
    let mut go_test_files = BTreeMap::new();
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
        if matches!(node.kind.as_str(), "package" | "package_instance") {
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
        if edge.environment == "test" && candidates.contains_key(edge.source.as_str()) {
            test_sources.insert(edge.source.as_str());
        }
        if edge.kind == "contains"
            && (candidates.contains_key(edge.target.as_str())
                || cargo_packages.contains_key(edge.source.as_str()))
        {
            containers.insert(edge.target.as_str(), edge.source.as_str());
        }
        // Go のテスト用 build_unit は自身にパスを持たず、通常のソースも含む。
        // 収録済みのテストがすべて消えた場合だけ、この単位の実行候補を外す。
        if edge.kind == "contains"
            && let Some(&present) = go_test_files.get(edge.target.as_str())
        {
            *go_unit_has_tests.entry(edge.source.as_str()).or_default() |= present;
        }
    }
    let mut tests = BTreeMap::new();
    let mut files = BTreeSet::new();
    let mut hints = BTreeSet::new();
    for (id, candidate) in candidates {
        check_impact_cancellation(cancellation)?;
        let node = candidate.node;
        let Some(match_reason) = test_match_reason(node, test_sources.contains(id)) else {
            continue;
        };
        let path = path_of(node).filter(|p| RepositoryRelativePath::parse(p).is_ok());
        if path.is_some_and(|path| removed.contains(path))
            || (node.kind == "build_unit" && go_unit_has_tests.get(id) == Some(&false))
        {
            continue;
        }
        let package = property(node, "package_id").and_then(|id| packages.get(id));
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
            depth: candidate.path.len(),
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
    // 新規テストはまだスナップショットにないことがある。削除や移動元は選ばない。
    let mut unmapped = BTreeSet::new();
    for mapping in mappings {
        check_impact_cancellation(cancellation)?;
        let Some(path) = mapping.change.new_path.as_deref() else {
            continue;
        };
        if matches!(mapping.change.status.as_str(), "deleted" | "D")
            || removed.contains(path)
            || files.contains(path)
            || !test_path(path)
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
    use super::*;
    use crate::{
        ImpactFilters, deleted_code_impact_between, impact,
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
}
