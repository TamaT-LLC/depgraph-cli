#![cfg(unix)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};

use anyhow::Result;
use depgraph_core::{
    BlockerKind, CancellationToken, FindingKind, HealthFinding, ImpactFilters, ScanCacheMode,
    doctor_for_root,
    service::{
        DepgraphCapability, DepgraphCapabilitySet, DepgraphService, DepgraphServiceConfig,
        HealthFindingsRequest, ImpactRequest, ScanRequest,
    },
    why,
    worker::{detect_adapters, repository::AdapterKind},
};
use depgraph_store::Store;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn service(root: &Path, db: &Path) -> Result<DepgraphService> {
    Ok(DepgraphService::new(DepgraphServiceConfig::new(
        root,
        db,
        DepgraphCapabilitySet::try_new([DepgraphCapability::Read, DepgraphCapability::StoreWrite])?,
        Default::default(),
    )?))
}

#[tokio::test]
async fn python_static_scan_persists_graph_without_running_project_code() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    let db = temp.path().join("graph.sqlite");
    fs::create_dir_all(root.join("pkg"))?;
    fs::create_dir(root.join("tests"))?;
    fs::write(
        root.join("pyproject.toml"),
        "[project]\nname='demo'\ndependencies=['requests']\n",
    )?;
    let marker = temp.path().join("executed");
    let payload = format!("open({:?}, 'w').close()\n", marker);
    fs::write(root.join("setup.py"), &payload)?;
    fs::write(root.join("sitecustomize.py"), &payload)?;
    fs::write(root.join("pkg/__init__.py"), "")?;
    fs::write(
        root.join("pkg/core.py"),
        format!("{payload}class Engine: pass\ndef run(): return Engine()\n"),
    )?;
    fs::write(
        root.join("pkg/app.py"),
        "from .core import run\nimport requests\n",
    )?;
    fs::write(root.join("tests/test_app.py"), "import pkg.app\n")?;
    fs::write(root.join("broken.py"), "def bad(:\n")?;

    let service = service(&root, &db)?;
    let scan = service
        .scan(&ScanRequest::new(false, ScanCacheMode::Enabled))
        .await?;
    assert!(!marker.exists());
    let outcome = scan.outcome();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    let store = Store::open(&db)?;
    assert_eq!(
        store.latest_successful_id()?.as_ref(),
        Some(&outcome.scan_id)
    );
    let units = store.analysis_units(&outcome.scan_id)?;
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].adapter, "python");
    assert_eq!(units[0].status, "completed");
    let analysis = outcome.analysis.as_ref().expect("analysis progress");
    assert_eq!(analysis.units.len(), 1);
    let diagnosis = analysis.units[0]
        .diagnosis
        .as_ref()
        .expect("Python diagnosis");
    assert_eq!(diagnosis.checkpoint, "not-stored:no-checkpoint-key");
    let facts = diagnosis.worker.as_ref().expect("completed stream");
    assert_eq!(facts.incomplete_reasons, ["syntax_error"]);
    assert!(!facts.semantic_complete);
    let graph = store.load_snapshot(&outcome.scan_id)?;
    assert!(!graph.coverage.project_code_executed);
    assert_eq!(graph.coverage.unsupported_syntax, 1);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|d| d.code == "syntax_error" && d.path.as_deref() == Some("broken.py"))
    );
    let node = |kind: &str, name: &str| {
        graph
            .nodes
            .iter()
            .find(|n| {
                n.kind == kind && n.display_name == name && n.properties["language"] == "python"
            })
            .unwrap_or_else(|| panic!("missing {kind} {name}"))
    };
    let package = node("package_instance", "pkg");
    let core = node("file", "pkg/core.py");
    let app = node("file", "pkg/app.py");
    let test = node("file", "tests/test_app.py");
    let function = node("symbol", "run");
    let class = node("symbol", "Engine");
    assert_eq!(function.properties["symbol_kind"], "function");
    assert_eq!(class.properties["symbol_kind"], "class");
    assert_eq!(test.properties["test"], true);
    let edge = |kind: &str, from: &str, to: &str| {
        graph
            .edges
            .iter()
            .any(|e| e.kind == kind && e.source == from && e.target == to)
    };
    assert!(edge("contains", &package.id, &core.id));
    assert!(edge("contains", &core.id, &function.id));
    assert!(edge("contains", &core.id, &class.id));
    assert!(edge("imports", &app.id, &core.id));
    assert!(edge("imports", &test.id, &app.id));
    assert!(edge(
        "imports",
        &app.id,
        &node("external_system", "requests").id
    ));

    let mut snapshot = service.start_snapshot_request("current")?;
    let request = ImpactRequest::try_new(
        "file:pkg/core.py",
        None,
        ImpactFilters::new(None, vec![], vec![], 100, 100)?,
    )?;
    let result = service.impact(&mut snapshot, &request, &CancellationToken::new())?;
    let impacts = &result.impact().impacts;
    assert!(impacts.iter().any(|i| i.node.id == app.id && i.depth == 1));
    assert!(impacts.iter().any(|i| i.node.id == test.id && i.depth == 2));
    let path = why(&graph, "file:tests/test_app.py", "file:pkg/core.py")?;
    assert!(path.path_found);
    assert_eq!(path.steps.len(), 2);
    assert_eq!(path.steps[0].edge.target, app.id);
    assert_eq!(path.steps[1].edge.target, core.id);
    assert!(path.steps.iter().all(|s| s.edge.kind == "imports"));
    Ok(())
}

fn health_findings(
    service: &DepgraphService,
    kinds: Vec<FindingKind>,
) -> Result<Vec<HealthFinding>> {
    let mut snapshot = service.start_snapshot_request("current")?;
    Ok(service
        .health_findings(
            &mut snapshot,
            &HealthFindingsRequest::try_new(kinds, vec![], vec![], 100)?,
            &CancellationToken::new(),
        )?
        .findings()
        .to_vec())
}

#[tokio::test]
async fn issue_829_dependency_findings_compare_python_manifests() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    fs::create_dir_all(root.join("tests"))?;
    fs::create_dir_all(root.join("libs/core"))?;
    fs::create_dir_all(root.join("libs/grouped"))?;
    for (path, content) in [
        (
            "pyproject.toml",
            // Only the first list can have findings.
            "[project]\nname='demo'\ndependencies=['Web_Client', 'other-name>=1', 'core @ file:libs/core', 'grouped>=1']\n\
             [project.optional-dependencies]\nhttp=['unused-extra']\n\
             [dependency-groups]\ndev=['unused-tool', 'test-runner', 'Web-Client', 'grouped @ file:libs/grouped']\n",
        ),
        ("libs/core/pyproject.toml", "[project]\nname='core'\n"),
        // The imports of this one follow the source that the group gives.
        ("libs/grouped/pyproject.toml", "[project]\nname='grouped'\n"),
        ("libs/grouped/grouped.py", ""),
        ("setup.cfg", "[options]\ninstall_requires =\n    from-cfg\n"),
        ("requirements-dev.txt", "test-runner==1\n"),
        // The graph has no declaration of this one.
        ("requirements-empty.txt", "# None yet.\n"),
        (
            "app.py",
            "import web_client\nimport from_cfg\nimport grouped\nimport other\n",
        ),
        ("tests/test_app.py", "import test_runner\n"),
    ] {
        fs::write(root.join(path), content)?;
    }
    let service = service(&root, &temp.path().join("graph.sqlite"))?;
    let request = ScanRequest::new(false, ScanCacheMode::Enabled);
    assert_eq!(service.scan(&request).await?.outcome().exit_code, 0);

    let findings = || {
        health_findings(
            &service,
            vec![
                FindingKind::UnusedDependency,
                FindingKind::TestOnlyDependency,
                FindingKind::ManifestMismatch,
            ],
        )
    };
    let scanned = findings()?;
    assert_eq!(scanned.len(), 1, "{scanned:#?}");
    let unused = &scanned[0];
    assert_eq!(unused.kind, FindingKind::UnusedDependency);
    assert!(unused.reason.ends_with(": other-name"));
    assert_eq!(
        unused.location.as_ref().map(|location| &*location.path),
        Some("pyproject.toml")
    );
    let blockers: Vec<_> = unused.blockers.iter().map(|blocker| blocker.kind).collect();
    assert_eq!(blockers, [BlockerKind::IncompleteCoverage]);

    fs::write(
        root.join("pyproject.toml"),
        "[project]\nname='demo'\ndependencies=['web.client', 'added', 'core @ file:libs/core', 'grouped']\n",
    )?;
    fs::write(root.join("requirements-empty.txt"), "first\n")?;
    let edited = findings()?;
    let mismatches: BTreeSet<_> = edited
        .iter()
        .filter(|finding| finding.kind == FindingKind::ManifestMismatch)
        .map(|finding| finding.reason.as_str())
        .collect();
    assert_eq!(
        mismatches,
        BTreeSet::from([
            "graph dependency site is absent from the request-fixed manifest: other-name",
            "manifest pyproject.toml declares added but the snapshot has no matching site",
            "manifest requirements-empty.txt declares first but the snapshot has no matching site",
        ])
    );
    Ok(())
}

#[tokio::test]
async fn issue_829_a_rejected_python_manifest_is_no_mismatch_until_it_changes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    fs::create_dir_all(&root)?;
    let manifest = "[options]\ninstall_requires =\n    unread\n";
    // The worker rejects the repeated section.
    fs::write(root.join("setup.cfg"), format!("{manifest}[options]\n"))?;
    let service = service(&root, &temp.path().join("graph.sqlite"))?;
    let request = ScanRequest::new(false, ScanCacheMode::Enabled);
    service.scan(&request).await?;

    let mismatches = || -> Result<Vec<_>> {
        Ok(
            health_findings(&service, vec![FindingKind::ManifestMismatch])?
                .into_iter()
                .map(|finding| finding.reason)
                .collect(),
        )
    };
    assert_eq!(mismatches()?, Vec::<String>::new());
    fs::write(root.join("setup.cfg"), manifest)?;
    assert_eq!(
        mismatches()?,
        ["manifest setup.cfg declares unread but the snapshot has no matching site"]
    );
    Ok(())
}

#[test]
fn python_detection_accepts_each_marker_and_excludes_environment_directories() -> Result<()> {
    let project = tempfile::tempdir()?;
    let root = project.path();
    for dir in [
        ".git",
        ".venv",
        "venv",
        "target",
        "build",
        "dist",
        ".next",
        ".tox",
        "__pycache__",
        "node_modules",
    ] {
        let nested = root.join(dir);
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("ignored.py"), "")?;
    }
    assert!(detect_adapters(root, false)?.is_empty());
    fs::create_dir(root.join("nested"))?;
    for name in [
        "a.py",
        "a.pyi",
        "pyproject.toml",
        "setup.cfg",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements.in",
        "dev-requirements.txt",
    ] {
        let path = root.join("nested").join(name);
        fs::write(&path, "")?;
        let adapters = detect_adapters(root, false)?;
        assert_eq!(adapters, [AdapterKind::Python], "{name}");
        fs::remove_file(path)?;
    }
    // 要件を書いた文書だけのプロジェクトを、Python とみなさない。
    let documents = root.join("requirements");
    fs::create_dir(&documents)?;
    fs::write(documents.join("login.txt"), "Users can log in.")?;
    assert!(detect_adapters(root, false)?.is_empty());
    Ok(())
}

// Rust の CI は他言語のワーカーをビルドする前にも走る。混在テストの
// Go 側は最小の正常な応答を返し、環境変数は子プロセス内だけに設定する。
fn run_child(test: &str, command: &mut Command) -> Result<()> {
    let output = command
        .args(["--exact", test, "--nocapture"])
        .env("DEPGRAPH_TEST_PYTHON_CHILD", "1")
        .output()?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8(output.stdout)?.contains("1 passed"));
    Ok(())
}

fn run_with_go_fixture(test: &str, python: Option<&Path>) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let worker = temp.path().join("go-worker");
    fs::write(
        &worker,
        r#"#!/bin/sh
set -eu
if [ "$1" = "--version" ]; then
  echo 'depgraph-go-worker 0.1.0 (protocol 1.0)'
  exit 0
fi
root="$2"
scan="$4"
common='"protocol_version":"1.0","adapter":"go","adapter_version":"0.1.0"'
coverage='{"profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,"dependency_sites":0,"resolved":0,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,"project_code_executed":false,"completeness":["syntax-complete"],"reasons":[]}'
cat <<END
{$common,"scan_id":"$scan","seq":1,"event":"scan_started","root":"$root","safe_mode":true,"project_code_executed":false}
{$common,"scan_id":"$scan","seq":2,"event":"profile_declared","profile":{"id":"go:test","language":"go"}}
{$common,"scan_id":"$scan","seq":3,"event":"file_completed","path":"go.mod","discovered_sites":0,"emitted_sites":0,"skipped_sites":0,"skipped":false}
{$common,"scan_id":"$scan","seq":4,"event":"profile_completed","profile_id":"go:test","coverage":$coverage}
{$common,"scan_id":"$scan","seq":5,"event":"scan_completed","coverage":$coverage}
END
"#,
    )?;
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o700))?;
    let mut command = Command::new(std::env::current_exe()?);
    command.env("DEPGRAPH_GO_WORKER", worker);
    if let Some(path) = python {
        command.env("DEPGRAPH_PYTHON_WORKER", path);
    } else {
        command.env_remove("DEPGRAPH_PYTHON_WORKER");
    }
    run_child(test, &mut command)
}

#[tokio::test]
async fn non_python_scan_schedules_only_detected_languages() -> Result<()> {
    if std::env::var_os("DEPGRAPH_TEST_PYTHON_CHILD").is_none() {
        return run_with_go_fixture("non_python_scan_schedules_only_detected_languages", None);
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    let db = temp.path().join("graph.sqlite");
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='demo'\nversion='0.1.0'\n",
    )?;
    fs::write(root.join("src/lib.rs"), "pub fn hello() {}")?;
    fs::write(root.join("go.mod"), "module example.com/demo\ngo 1.22\n")?;
    fs::write(root.join("main.go"), "package main\nfunc main() {}\n")?;
    fs::write(root.join("package.json"), r#"{"name":"demo"}"#)?;
    fs::write(root.join("index.js"), "export const demo = 1;")?;
    let adapters = detect_adapters(&root, false)?;
    assert_eq!(
        adapters.iter().map(|a| a.name()).collect::<Vec<_>>(),
        ["rust", "go", "web"]
    );
    let scan = service(&root, &db)?
        .scan(&ScanRequest::new(false, ScanCacheMode::Disabled))
        .await?;
    let store = Store::open(&db)?;
    let units = store.analysis_units(&scan.outcome().scan_id)?;
    assert!(
        units
            .iter()
            .any(|u| u.adapter == "go" && u.status == "completed"),
        "{units:?}"
    );
    assert!(!units.iter().any(|u| u.adapter == "python"));
    assert!(
        !scan
            .outcome()
            .diagnostics
            .iter()
            .any(|d| d.code.contains("python") || d.message.contains("python"))
    );
    Ok(())
}

#[tokio::test]
async fn doctor_reports_python_within_agent_worker_limit() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path().join("graph.sqlite"))?;
    let report = doctor_for_root(&store, temp.path()).await?;
    assert_eq!(report.workers.len(), 3);
    assert!(report.toolchains["python3"].starts_with("Python 3."));
    assert!(report.toolchains["python-worker"].starts_with("depgraph-python-worker "));
    Ok(())
}

#[tokio::test]
async fn missing_python_worker_preserves_go_scan() -> Result<()> {
    if std::env::var_os("DEPGRAPH_TEST_PYTHON_CHILD").is_none() {
        let tmp = tempfile::tempdir()?;
        return run_with_go_fixture(
            "missing_python_worker_preserves_go_scan",
            Some(&tmp.path().join("missing.py")),
        );
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    let db = temp.path().join("graph.sqlite");
    fs::create_dir(&root)?;
    fs::write(root.join("go.mod"), "module example.com/demo\ngo 1.22\n")?;
    fs::write(root.join("module.py"), "x = 1")?;
    let scan = service(&root, &db)?
        .scan(&ScanRequest::new(false, ScanCacheMode::Enabled))
        .await?;
    let outcome = scan.outcome();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    let store = Store::open(&db)?;
    let graph = store.load_snapshot(&outcome.scan_id)?;
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|d| d.code == "python-worker-unavailable")
    );
    assert!(graph.profiles.iter().any(|profile| profile.id == "go:test"));
    Ok(())
}

#[tokio::test]
async fn truncated_python_protocol_is_not_promoted() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("app.py"), "class Engine: pass")?;
    let mut store = Store::open(temp.path().join("graph.sqlite"))?;
    let mut config = depgraph_core::config::Config::default();
    config.scan.max_protocol_bytes = 1024;
    config.scan.max_protocol_line_bytes = 1024;
    let outcome = depgraph_core::run_scan(&mut store, root, &config, false).await?;
    assert_eq!(outcome.exit_code, 3, "{outcome:?}");
    assert!(
        outcome
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("protocol output exceeded")
    );
    assert_eq!(store.latest_successful_id()?, None);
    Ok(())
}

#[tokio::test]
async fn rejects_repository_interpreter_and_worker_override() -> Result<()> {
    if let Some(project) = std::env::var_os("DEPGRAPH_TEST_PYTHON_PROJECT") {
        let root = Path::new(&project);
        let temp = tempfile::tempdir()?;
        let scan = service(root, &temp.path().join("graph.sqlite"))?
            .scan(&ScanRequest::new(false, ScanCacheMode::Enabled))
            .await?;
        let expected = if std::env::var_os("DEPGRAPH_PYTHON_WORKER").is_some() {
            4
        } else {
            0
        };
        assert_eq!(scan.outcome().exit_code, expected, "{:?}", scan.outcome());
        assert_eq!(
            scan.outcome()
                .diagnostics
                .iter()
                .any(|d| d.code == "security-policy"),
            expected == 4
        );
        assert!(!root.join("executed").exists());
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let marker = root.join("executed");
    fs::write(
        root.join("python3"),
        format!("#!/bin/sh\n: > '{}'\nexit 1\n", marker.display()),
    )?;
    fs::set_permissions(root.join("python3"), fs::Permissions::from_mode(0o700))?;
    let worker = root.join("unsafe.py");
    fs::write(&worker, format!("open({marker:?}, 'w').close()\n"))?;
    let path = std::env::var_os("PATH").expect("PATH");
    // 解析対象内にある実行ファイルでも、埋め込み版だけを許可する。
    let executable = root.join("embedded");
    fs::copy(std::env::current_exe()?, &executable)?;
    let mut cmd = Command::new(&executable);
    cmd.env("DEPGRAPH_TEST_PYTHON_PROJECT", root)
        .env(
            "PATH",
            std::env::join_paths(
                std::iter::once(root.to_owned()).chain(std::env::split_paths(&path)),
            )?,
        )
        .env_remove("DEPGRAPH_PYTHON_WORKER");
    run_child(
        "rejects_repository_interpreter_and_worker_override",
        &mut cmd,
    )?;
    assert!(!marker.exists());
    for script in [&worker, &executable] {
        let mut cmd = Command::new(&executable);
        cmd.env("DEPGRAPH_TEST_PYTHON_PROJECT", root)
            .env("DEPGRAPH_PYTHON_WORKER", script);
        run_child(
            "rejects_repository_interpreter_and_worker_override",
            &mut cmd,
        )?;
    }
    assert!(!marker.exists());
    Ok(())
}

#[tokio::test]
async fn failed_python_output_is_discarded_without_caching_the_degraded_graph() -> Result<()> {
    if std::env::var_os("DEPGRAPH_TEST_PYTHON_CHILD").is_none() {
        let temp = tempfile::tempdir()?;
        let script = temp.path().join("fails.py");
        // 正常なストリームを全て出力した後に異常終了する。
        fs::write(
            &script,
            include_str!("../../../workers/python/depgraph_python_worker.py").replace(
                "raise SystemExit(main())",
                "main()\n    raise SystemExit(0 if '--version' in sys.argv else 7)",
            ),
        )?;
        return run_with_go_fixture(
            "failed_python_output_is_discarded_without_caching_the_degraded_graph",
            Some(&script),
        );
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("go.mod"), "module example.com/demo\ngo 1.22\n")?;
    fs::write(root.join("module.py"), "class Incomplete: pass")?;
    let db = temp.path().join("graph.sqlite");
    let service = service(&root, &db)?;
    let request = ScanRequest::new(false, ScanCacheMode::Enabled);
    let mixed = service.scan(&request).await?;
    let outcome = mixed.outcome();
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|d| d.code == "python-worker-failed")
    );
    assert!(!outcome.cache_events.iter().any(|e| e.outcome == "stored"));
    let store = Store::open(&db)?;
    let graph = store.load_snapshot(&outcome.scan_id)?;
    assert_eq!(graph.profiles.len(), 1);
    assert_eq!(graph.profiles[0].id, "go:test");
    assert!(
        !graph
            .nodes
            .iter()
            .any(|n| n.properties["language"] == "python")
    );
    fs::remove_file(root.join("go.mod"))?;
    let single = service.scan(&request).await?;
    assert_eq!(single.outcome().exit_code, 3);
    assert_eq!(
        store.latest_successful_id()?.as_ref(),
        Some(&outcome.scan_id)
    );
    Ok(())
}

#[test]
fn python_content_hashes_satisfy_the_protocol_schema_and_safe_validation() -> Result<()> {
    let project = tempfile::tempdir()?;
    let root = project.path();
    fs::write(root.join("app.py"), "import os\r\ndef run(): pass\r\n")?;
    fs::write(root.join("broken.py"), "def bad(:\n")?;
    fs::write(root.join("latin.py"), b"# \xe9\n")?;
    fs::write(root.join("huge.py"), "#".repeat((1 << 20) + 1))?;
    fs::write(root.join("requirements.txt"), "requests\n")?;
    let worker = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../workers/python/depgraph_python_worker.py");
    let output = Command::new("python3")
        .args(["-I", "-B", "-S"])
        .arg(worker)
        .arg("--root")
        .arg(root)
        .args(["--scan-id", "schema"])
        .output()?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let validated = depgraph_protocol::validate_safe_ndjson(output.stdout.as_slice())?;
    let schema: Value = serde_json::from_str(depgraph_protocol::PROTOCOL_SCHEMA)?;
    let validator = jsonschema::validator_for(&schema)?;
    let mut hashes = BTreeMap::new();
    let mut events = 0;
    for line in output.stdout.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        events += 1;
        let event: Value = serde_json::from_slice(line)?;
        let errors = validator
            .iter_errors(&event)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        assert!(errors.is_empty(), "{event}: {errors:?}");
        if event["node"]["kind"] == "file" {
            let properties = &event["node"]["properties"];
            hashes.insert(
                properties["path"].as_str().expect("path").to_owned(),
                properties.get("content_hash").cloned(),
            );
        }
    }
    assert_eq!(events, validated.events.len());
    let mut expected = BTreeMap::from([("huge.py".to_owned(), None)]);
    for name in ["app.py", "broken.py", "latin.py", "requirements.txt"] {
        let digest = format!("sha256:{:x}", Sha256::digest(fs::read(root.join(name))?));
        expected.insert(name.to_owned(), Some(Value::String(digest)));
    }
    assert_eq!(hashes, expected);
    Ok(())
}

#[tokio::test]
async fn deleted_impact_compares_scanned_python_contents() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?.join("project");
    fs::create_dir_all(root.join("pkg"))?;
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&root)
            .args(["-c", "user.name=Fixture"])
            .args(["-c", "user.email=test@example.invalid"])
            .args(args)
            .output()
            .expect("git");
        assert!(output.status.success(), "{output:?}");
    };
    git(&["init", "--quiet"]);
    let source = "def run():\n    return 1\n";
    fs::write(root.join("old.py"), source)?;
    fs::write(root.join("pkg/__init__.py"), "")?;
    git(&["add", "--all"]);
    git(&["commit", "--no-gpg-sign", "--quiet", "-m", "base"]);
    let service = service(&root, &temp.path().join("graph.sqlite"))?;
    let deleted = |base: &str, target: &str| -> Result<Vec<String>> {
        let token = CancellationToken::new();
        let result = service.deleted_code_impact_between(
            &mut service.start_snapshot_request_for_scan(base, &token)?,
            &mut service.start_snapshot_request_for_scan(target, &token)?,
            &ImpactFilters::new(None, vec![], vec![], 100, 100)?,
            &token,
        )?;
        let mut names = result
            .deleted_nodes
            .into_iter()
            .map(|node| node.display_name)
            .collect::<Vec<_>>();
        names.sort();
        Ok(names)
    };
    let survived = Vec::<String>::new();
    let base = cached_scan(&service, false).await?;

    // 1. 旧ファイルを消し、本体だけ違う新ファイルを足す。
    fs::remove_file(root.join("old.py"))?;
    fs::write(root.join("new.py"), source.replace("return 1", "return 2"))?;
    git(&["add", "--all"]);
    let replaced = cached_scan(&service, false).await?;
    assert_eq!(deleted(&base, &replaced)?, ["old.py", "run"]);
    // 2. scan 後に旧ファイルと同じ内容へ編集する。
    fs::write(root.join("new.py"), source)?;
    git(&["add", "--all"]);
    assert_eq!(deleted(&base, &replaced)?, ["old.py", "run"]);
    // 3. 未コミットの同じ内容の移動。
    let moved = cached_scan(&service, false).await?;
    assert_eq!(deleted(&base, &moved)?, survived);
    // 4. scan 後に移動を元へ戻す。
    git(&["mv", "new.py", "old.py"]);
    assert_eq!(deleted(&base, &moved)?, survived);

    // パッケージをまたぐ移動も同じ規則で判定する。
    git(&["mv", "old.py", "pkg/run.py"]);
    let nested = cached_scan(&service, false).await?;
    assert_eq!(deleted(&base, &nested)?, survived);
    git(&["mv", "pkg/run.py", "old.py"]);
    assert_eq!(deleted(&base, &nested)?, survived);
    Ok(())
}

async fn cached_scan(service: &DepgraphService, hit: bool) -> Result<String> {
    let scan = service
        .scan(&ScanRequest::new(false, ScanCacheMode::Enabled))
        .await?;
    let out = scan.outcome();
    assert_eq!(out.exit_code, 0, "{out:?}");
    let events = &out.cache_events;
    assert_eq!(
        events
            .iter()
            .any(|e| e.layer == depgraph_store::CacheLayer::Semantic
                && e.outcome == "hit"
                && e.reason == "validated"),
        hit,
        "{events:?}"
    );
    assert_eq!(
        events
            .iter()
            .any(|e| e.layer == depgraph_store::CacheLayer::Semantic && e.outcome == "stored"),
        !hit,
        "{events:?}"
    );
    Ok(out.scan_id.clone())
}

#[tokio::test]
async fn python_cache_tracks_inventory_sources_and_manifests() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    fs::create_dir_all(root.join("target/debug"))?;
    fs::write(root.join(".gitignore"), "ignored.py\n")?;
    fs::write(root.join("ignored.py"), "def broken(:")?;
    fs::write(root.join("target/debug/generated.py"), "def broken(:")?;
    fs::write(root.join("app.py"), "def before(): pass")?;
    let db = temp.path().join("graph.sqlite");
    let service = service(&root, &db)?;
    let first = cached_scan(&service, false).await?;
    let store = Store::open(&db)?;
    assert_eq!(store.load_snapshot(&first)?.coverage.files_analyzed, 1);
    assert_eq!(store.load_snapshot(&first)?.coverage.files_skipped, 0);
    fs::write(root.join("ignored.py"), "def ignored(): pass")?;
    cached_scan(&service, true).await?;
    fs::write(root.join("app.py"), "def after(): pass")?;
    let changed = cached_scan(&service, false).await?;
    let graph = store.load_snapshot(&changed)?;
    assert!(graph.nodes.iter().any(|n| n.display_name == "after"));
    assert!(!graph.nodes.iter().any(|n| n.display_name == "before"));
    for (name, contents) in [
        ("lib.pyi", "def stub(): ..."),
        ("pyproject.toml", "[project]\nname='demo'"),
        ("setup.cfg", "[metadata]\nname=demo"),
        ("requirements-dev.txt", "requests"),
    ] {
        fs::write(root.join(name), contents)?;
        cached_scan(&service, false).await?;
    }
    cached_scan(&service, true).await?;
    Ok(())
}

#[tokio::test]
async fn mixed_cache_tracks_python_worker_content_and_version() -> Result<()> {
    if std::env::var_os("DEPGRAPH_TEST_PYTHON_CHILD").is_none() {
        let temp = tempfile::tempdir()?;
        let script = temp.path().join("worker.py");
        fs::write(script.with_extension("version"), "0.1.0")?;
        fs::write(
            &script,
            include_str!("../../../workers/python/depgraph_python_worker.py").replace(
                "VERSION = \"0.1.0\"",
                "from pathlib import Path\nVERSION = Path(__file__).with_suffix('.version').read_text()",
            ),
        )?;
        return run_with_go_fixture(
            "mixed_cache_tracks_python_worker_content_and_version",
            Some(&script),
        );
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("go.mod"), "module example.com/demo\ngo 1.22\n")?;
    fs::write(root.join("module.py"), "x = 1")?;
    let service = service(&root, &temp.path().join("graph.sqlite"))?;
    cached_scan(&service, false).await?;
    cached_scan(&service, true).await?;
    fs::write(root.join("module.py"), "x = 2")?;
    cached_scan(&service, false).await?;
    let script = std::env::var_os("DEPGRAPH_PYTHON_WORKER").expect("worker");
    let source = fs::read_to_string(&script)?;
    fs::write(&script, format!("{source}\n# updated\n"))?;
    cached_scan(&service, false).await?;
    cached_scan(&service, true).await?;
    // スクリプトのハッシュが同じでも、報告するバージョンが変われば無効になる。
    fs::write(Path::new(&script).with_extension("version"), "0.2.0")?;
    cached_scan(&service, false).await?;
    cached_scan(&service, true).await?;
    Ok(())
}

#[tokio::test]
async fn python_cache_tracks_interpreter_version() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let Some(version) = std::env::var_os("DEPGRAPH_TEST_PYTHON_VERSION") else {
        let path = std::env::var_os("PATH").expect("PATH");
        let python = std::env::split_paths(&path)
            .map(|dir| dir.join("python3"))
            .find(|p| p.is_file())
            .expect("python3");
        let bin = temp.path();
        std::os::unix::fs::symlink(python, bin.join("python3.real"))?;
        fs::write(
            bin.join("python3"),
            r#"#!/bin/sh
if [ "$4" = "--version" ]; then
  exec /bin/cat "$0.version"
fi
exec "$0.real" "$@"
"#,
        )?;
        fs::set_permissions(bin.join("python3"), fs::Permissions::from_mode(0o700))?;
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env("DEPGRAPH_TEST_PYTHON_VERSION", bin.join("python3.version"))
            .env(
                "PATH",
                std::env::join_paths(
                    std::iter::once(bin.to_owned()).chain(std::env::split_paths(&path)),
                )?,
            )
            .env_remove("DEPGRAPH_PYTHON_WORKER");
        return run_child("python_cache_tracks_interpreter_version", &mut cmd);
    };
    let root = temp.path().join("project");
    fs::create_dir(&root)?;
    fs::write(root.join("app.py"), "x = 1")?;
    let service = service(&root, &temp.path().join("graph.sqlite"))?;
    fs::write(&version, "Python 3.11.0")?;
    cached_scan(&service, false).await?;
    cached_scan(&service, true).await?;
    fs::write(&version, "Python 3.12.0")?;
    cached_scan(&service, false).await?;
    cached_scan(&service, true).await?;
    Ok(())
}

#[tokio::test]
async fn issue_832_entry_files_are_not_probable_unused_files() -> Result<()> {
    use depgraph_core::{BlockerKind, FindingKind, service::HealthFindingsRequest};

    let temp = tempfile::tempdir()?;
    let root = temp.path().join("project");
    for (path, content) in [
        (
            "pyproject.toml",
            "[project]\nname='demo'\n[project.scripts]\ndemo='demo.cli:main'\n",
        ),
        ("src/demo/__init__.py", ""),
        ("src/demo/cli.py", "def main(): pass\n"),
        ("src/demo/idle.py", "def idle(): pass\n"),
        ("tests/conftest.py", ""),
        ("tests/test_cli.py", "def test_cli(): pass\n"),
    ] {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("parent"))?;
        fs::write(path, content)?;
    }
    let service = service(&root, &temp.path().join("graph.sqlite"))?;
    let request = ScanRequest::new(false, ScanCacheMode::Enabled);
    assert_eq!(service.scan(&request).await?.outcome().exit_code, 0);
    let mut snapshot = service.start_snapshot_request("current")?;
    let listed = service.health_findings(
        &mut snapshot,
        &HealthFindingsRequest::try_new(vec![FindingKind::UnusedFile], vec![], vec![], 100)?,
        &CancellationToken::new(),
    )?;
    let blockers: BTreeMap<_, Vec<_>> = listed
        .findings()
        .iter()
        .map(|finding| {
            let location = finding.location.as_ref().expect("file location");
            let kinds = finding.blockers.iter().map(|blocker| blocker.kind);
            (location.path.as_str(), kinds.collect())
        })
        .collect();
    let entry = vec![BlockerKind::EntryPoint];
    assert_eq!(
        blockers,
        BTreeMap::from([
            ("pyproject.toml", entry.clone()),
            ("src/demo/__init__.py", entry.clone()),
            ("src/demo/cli.py", entry.clone()),
            ("src/demo/idle.py", vec![]),
            ("tests/conftest.py", entry.clone()),
            ("tests/test_cli.py", entry),
        ])
    );
    Ok(())
}
