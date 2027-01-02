use assert_cmd::Command;
use depgraph_core::worker::{AdapterKind, locate_worker};
use depgraph_store::Store;
use predicates::str::contains;
use serde_json::{Value, json};
use std::{fs, path::PathBuf};
use tempfile::TempDir;

const POLICY: &str = r#"
schema_version = 1
[policy]
schema_version = "1.0"
layers = [{name="app", glob="mid.go"}, {name="lib", glob="lib.go"}]
deny = [{id="boundary", from="app", to="lib", severity="warning"}]
"#;

// 同じグラフを Store と scan のワーカー境界で使う。base だけに削除対象を残す。
fn events(root: &str, scan: &str, base: bool) -> Vec<Value> {
    let mut events = vec![
        json!({"event":"scan_started","root":root,"safe_mode":true,"project_code_executed":false}),
        json!({"event":"profile_declared","profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}}),
    ];
    let mut files = vec![
        "lib.go",
        "mid.go",
        "direct_test.go",
        "indirect_test.go",
        "owner.go",
    ];
    let mut edges = vec![
        ("direct_test.go", "lib.go", "imports"),
        ("mid.go", "lib.go", "imports"),
        ("indirect_test.go", "mid.go", "imports"),
        ("owner.go", "lib.go", "contains"),
    ];
    if base {
        files.extend(["old.go", "retired.go"]);
        edges.push(("mid.go", "old.go", "imports"));
        edges.push(("retired.go", "old.go", "imports"));
    }
    for file in &files {
        events.push(json!({"event":"node_upsert","node":{
            "id":file,"kind":"file","locator":format!("file://{file}"),"display_name":file,
            "properties":{"path":file,"language":"go"}
        }}));
    }
    for (source, target, kind) in edges {
        events.push(json!({"event":"edge_upsert","edge":{
            "id":format!("{source}->{target}"),"source":source,"target":target,"kind":kind,
            "profile_id":"go:test","phase":"source","environment":"host","generated":false,
            "precision":"exact","resolution_status":"resolved","condition":{"op":"all","conditions":[]},
            "evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":source,
            "start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}}]
        }}));
    }
    for file in &files {
        events.push(json!({"event":"file_completed","path":file,"discovered_sites":0,"emitted_sites":0,"skipped_sites":0,"skipped":false}));
    }
    let coverage = json!({"profiles":1,"files_discovered":files.len(),"files_analyzed":files.len(),"files_skipped":0,
        "dependency_sites":0,"resolved":0,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,
        "project_code_executed":false,"completeness":["syntax-complete"],"reasons":[]});
    events.push(json!({"event":"profile_completed","profile_id":"go:test","coverage":coverage}));
    events.push(json!({"event":"scan_completed","coverage":coverage}));
    for (index, event) in events.iter_mut().enumerate() {
        event["protocol_version"] = json!("1.0");
        event["scan_id"] = json!(scan);
        event["adapter"] = json!("go");
        event["adapter_version"] = json!("0.1.0");
        event["seq"] = json!(index + 1);
    }
    events
}

struct Fixture {
    _temp: TempDir,
    root: PathBuf,
    store: PathBuf,
}

impl Fixture {
    fn empty() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let store = temp.path().join("graph.db");
        Self {
            _temp: temp,
            root,
            store,
        }
    }

    fn new() -> Self {
        let Self {
            _temp: temp,
            root,
            store,
        } = Self::empty();
        let git = |args: &[&str]| {
            let run = Command::new("git")
                .current_dir(&root)
                .args(args)
                .assert()
                .code(0);
            String::from_utf8(run.get_output().stdout.clone())
                .unwrap()
                .trim()
                .to_owned()
        };
        git(&["init", "--quiet"]);
        fs::write(
            root.join("go.mod"),
            "module example.test/cli\n\ngo 1.26.1\n",
        )
        .unwrap();
        fs::write(root.join(".depgraph.toml"), POLICY).unwrap();
        for file in [
            "lib.go",
            "mid.go",
            "direct_test.go",
            "indirect_test.go",
            "owner.go",
            "old.go",
        ] {
            fs::write(root.join(file), format!("package lib // {file}\n")).unwrap();
        }
        git(&["add", "."]);
        git(&[
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Test",
            "commit",
            "--no-gpg-sign",
            "-m",
            "base",
        ]);
        let head = git(&["rev-parse", "HEAD"]);
        let mut db = Store::open(&store).unwrap();
        for id in ["before", "after", "incomplete"] {
            db.start_scan_with_revision(id, &root, false, Some(&head))
                .unwrap();
            for event in events(root.to_str().unwrap(), id, id == "before") {
                db.ingest_event(&event).unwrap();
            }
            if id == "incomplete" {
                db.finish_scan(id, "failed", Some("fixture"), false)
                    .unwrap();
            } else {
                db.finish_scan(id, "completed", None, true).unwrap();
                let snapshot = db.current_snapshot_id().unwrap().unwrap();
                db.create_snapshot_name(id, &snapshot).unwrap();
            }
        }
        fs::remove_file(root.join("old.go")).unwrap();
        fs::write(root.join("lib.go"), "package lib // changed\n").unwrap();
        Self {
            _temp: temp,
            root,
            store,
        }
    }

    fn cli(&self, args: &[&str]) -> Command {
        let mut cmd = Command::cargo_bin("depgraph").unwrap();
        cmd.current_dir(&self.root)
            .arg("--store")
            .arg(&self.store)
            .args(args);
        cmd
    }

    fn json(&self, args: &[&str]) -> Value {
        let run = self.cli(args).arg("--json").assert().code(0);
        serde_json::from_slice(&run.get_output().stdout).unwrap()
    }
}

#[test]
fn impact_filters_paths_exact_file_and_attempt() {
    let f = Fixture::new();
    let plain = f.json(&["impact", "file:lib.go"]);
    assert_eq!(plain["data"]["root"]["id"], "lib.go");
    assert!(
        plain["data"]["impacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["node"]["id"] == "owner.go")
    );
    f.cli(&["impact", "file:lib"]).assert().code(2);
    let filtered = f.json(&[
        "impact",
        "file:lib.go",
        "--edge-kind",
        "imports",
        "--edge-kind",
        "contains",
        "--exclude-edge-kind",
        "contains",
        "--exclude-edge-kind",
        "declares",
    ]);
    assert_eq!(
        filtered["data"]["filters"]["edge_kinds"],
        json!(["contains", "imports"])
    );
    assert_eq!(
        filtered["data"]["filters"]["exclude_edge_kinds"],
        json!(["contains", "declares"])
    );
    assert_eq!(
        filtered["data"]["impacts"].as_array().unwrap().len() + 1,
        plain["data"]["impacts"].as_array().unwrap().len()
    );
    assert!(
        !filtered["data"]["impacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["node"]["id"] == "owner.go")
    );
    let attempt = f.json(&[
        "--scan-id",
        "attempt:incomplete",
        "impact",
        "--changed",
        "HEAD",
    ]);
    assert_eq!(attempt["partial"]["analysis_complete"], false);
    assert_eq!(attempt["data"]["mode"], "changed_set");
    assert_eq!(attempt["data"]["changed_nodes"][0]["id"], "lib.go");

    f.cli(&[
        "--scan-id",
        "attempt:incomplete",
        "impact",
        "file:lib.go",
        "--changed",
        "HEAD",
    ])
    .assert()
    .code(2);
    fs::rename(f.root.join(".git"), f.root.join("git-offline")).unwrap();
    fs::write(f.root.join("paths"), "\r\nlib.go\r\nlib.go\n\nmissing.go").unwrap();
    let file = f.json(&["impact", "--paths-from", "paths"]);
    assert_eq!(file["data"]["mappings"].as_array().unwrap().len(), 2);
    assert_eq!(file["data"]["unmapped"][0]["new_path"], "missing.go");
    let stdin = f
        .cli(&["impact", "--paths-from", "-", "--format", "json"])
        .write_stdin("missing.go\nlib.go\n")
        .assert()
        .code(0);
    assert_eq!(
        serde_json::from_slice::<Value>(&stdin.get_output().stdout).unwrap(),
        file
    );
    f.cli(&["impact", "--paths-from", "-"])
        .write_stdin("../outside.go")
        .assert()
        .code(2);
    f.cli(&["impact", "--paths-from", "-"])
        .write_stdin(vec![0xff])
        .assert()
        .code(2);
    fs::File::create(f.root.join("large"))
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    f.cli(&["impact", "--paths-from", "large"])
        .assert()
        .code(3)
        .stderr(contains("16 MiB"));
}

#[test]
fn empty_graph_filters_are_usage_errors() {
    let f = Fixture::new();
    for args in [
        &["impact", "file:lib.go"][..],
        &["deps", "file:lib.go"],
        &["dependents", "file:lib.go"],
        &["why", "file:mid.go", "file:lib.go"],
        &["export", "--format", "json"],
    ] {
        for flag in ["phase", "profile", "session", "environment"] {
            f.cli(args)
                .arg(format!("--{flag}"))
                .arg(if flag == "phase" { "" } else { "  " })
                .assert()
                .code(2)
                .stderr(contains(format!("{flag} filter must not be empty")));
        }
    }
}

#[test]
fn incompatible_options_are_usage_errors() {
    let f = Fixture::new();
    for args in [
        &["impact", "file:lib.go", "--paths-from", "-"][..],
        &["impact", "--changed", "HEAD", "--paths-from", "-"],
        &["affected-tests", "--paths-from", "-", "--changed", "HEAD"],
        &[
            "deleted-impact",
            "--base-scan-id",
            "before",
            "--changed",
            "HEAD",
            "--target-scan-id",
            "after",
        ],
        &["deleted-impact", "--base-scan-id", "before"],
        &["impact", "file:lib.go", "--json", "--format", "text"],
        &["policy", "before", "after", "--json", "--format", "sarif"],
        &[
            "policy",
            "before",
            "after",
            "--github-annotations",
            "--format",
            "html",
        ],
        &[
            "health",
            "audit",
            "--changed",
            "HEAD",
            "--json",
            "--format",
            "sarif",
        ],
        &[
            "audit",
            "--changed",
            "HEAD",
            "--format",
            "sarif",
            "--max-items",
            "1",
        ],
        &["scan", "--plan", "--fail-on", "warning"],
    ] {
        f.cli(args).assert().code(2);
    }
}

#[test]
fn impact_reports_cover_both_modes() {
    let f = Fixture::new();
    for input in [&["file:lib.go"][..], &["--changed", "HEAD"]] {
        f.cli(&["impact"])
            .args(input)
            .args(["--format", "markdown"])
            .assert()
            .code(0)
            .stdout(contains("## depgraph · 影響範囲"))
            .stdout(contains("mid"));
        f.cli(&["impact"])
            .args(input)
            .args(["--format", "html"])
            .assert()
            .code(0)
            .stdout(contains("<!doctype html>"))
            .stdout(contains("mid.go"));
    }
}

#[test]
fn deleted_nodes_and_dependents_use_the_base_graph() {
    let f = Fixture::new();
    let pair = [
        "deleted-impact",
        "--base-scan-id",
        "name:before",
        "--target-scan-id",
        "after",
    ];
    let result = f.json(&pair);
    assert_eq!(result["data"]["deleted_nodes"][0]["id"], "old.go");
    assert_eq!(result["data"]["impacts"][0]["node"]["id"], "mid.go");
    assert_eq!(
        result["data"]["impacts"][0]["still_present_in_target"],
        true
    );
    assert_eq!(result["data"]["impacts"][1]["node"]["id"], "retired.go");
    assert_eq!(
        result["data"]["impacts"][1]["still_present_in_target"],
        false
    );
    let current = f.json(&[
        "deleted-impact",
        "--base-scan-id",
        "before",
        "--target-scan-id",
        "current",
    ]);
    assert_eq!(current, result);
    f.cli(&pair)
        .assert()
        .code(0)
        .stdout(contains("deleted: file file://old.go"))
        .stdout(contains("dependent: file://mid.go"))
        .stdout(contains("still_present_in_target=true"));
    let git = f.json(&[
        "deleted-impact",
        "--base-scan-id",
        "before",
        "--changed",
        "HEAD",
    ]);
    assert_eq!(git["data"]["impacts"][0]["node"]["id"], "mid.go");
    assert_eq!(
        git["data"]["impacts"][0].get("still_present_in_target"),
        Some(&Value::Null)
    );
    f.cli(&[
        "deleted-impact",
        "--base-scan-id",
        "before",
        "--paths-from",
        "-",
        "--exclude-edge-kind",
        "imports",
    ])
    .write_stdin("old.go\n")
    .assert()
    .code(0)
    .stdout(contains("deleted_nodes=1 impacts=0"));
}

#[test]
fn python_exact_rename_keeps_the_caller_of_a_deleted_file() {
    let f = Fixture::empty();
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(&f.root)
            .args([
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "user.name=Test",
            ])
            .args(args)
            .assert()
            .code(0);
    };
    git(&["init", "--quiet"]);
    fs::write(f.root.join("gone.py"), "value = 1\n").unwrap();
    fs::write(
        f.root.join("old.py"),
        "import gone\ndef run(): return gone.value\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "--no-gpg-sign", "-m", "before"]);
    let scan = || {
        let run = f
            .cli(&["scan", "--json"])
            .env_remove("DEPGRAPH_PYTHON_WORKER")
            .assert()
            .code(0);
        let out: Value = serde_json::from_slice(&run.get_output().stdout).unwrap();
        out["scan_id"].as_str().unwrap().to_owned()
    };
    let base = scan();
    git(&["mv", "old.py", "new.py"]);
    git(&["rm", "gone.py"]);
    let changes = depgraph_core::read_git_changed_set(&f.root, "HEAD").unwrap();
    assert!(
        changes
            .changes
            .iter()
            .any(|change| change.status == "renamed" && change.similarity == Some(100))
    );
    let check_move = || {
        let target = scan();
        let result = f.json(&[
            "deleted-impact",
            "--base-scan-id",
            &base,
            "--target-scan-id",
            &target,
        ]);
        let deleted = result["data"]["deleted_nodes"].as_array().unwrap();
        assert_eq!(
            deleted
                .iter()
                .map(|node| node["properties"]["path"].as_str())
                .collect::<Vec<_>>(),
            [Some("gone.py")]
        );
        let caller = result["data"]["impacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["node"]["properties"]["path"] == "old.py")
            .expect("移動前の依存元");
        assert_eq!(caller["still_present_in_target"], true);
    };
    check_move();
    git(&["commit", "--no-gpg-sign", "-m", "after"]);
    check_move();
}

#[test]
fn changed_tests_omit_deleted_and_renamed_sources_even_if_reached_indirectly() {
    let f = Fixture::new();
    fs::remove_file(f.root.join("direct_test.go")).unwrap();
    Command::new("git")
        .current_dir(&f.root)
        .args(["mv", "indirect_test.go", "moved_test.go"])
        .assert()
        .code(0);
    for args in [
        &["affected-tests", "--changed", "HEAD"][..],
        &["affected-tests", "file:lib.go", "--changed", "HEAD"],
    ] {
        let result = f.json(args);
        assert_eq!(result["data"]["file_paths"], json!(["moved_test.go"]));
        assert_eq!(result["data"]["tests"], json!([]));
        assert_eq!(
            result["data"]["unmapped_test_files"],
            json!(["moved_test.go"])
        );
        assert_eq!(
            result["data"]["run_hints"],
            json!([{"runner":"go","package_path":"."}])
        );
    }
}

#[test]
fn direct_indirect_and_unmapped_tests_have_origins_and_hints() {
    let f = Fixture::new();
    let changed = f.json(&["affected-tests", "--changed", "HEAD"]);
    let tests = changed["data"]["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    assert_eq!(tests[0]["file_path"], "direct_test.go");
    assert_eq!(tests[0]["depth"], 1);
    assert_eq!(tests[1]["file_path"], "indirect_test.go");
    assert_eq!(tests[1]["depth"], 2);
    assert_eq!(tests[1]["reached_from"], json!(["lib.go"]));
    assert_eq!(changed["data"]["run_hints"][0]["runner"], "go");
    let explicit = f
        .cli(&["affected-tests", "--paths-from", "-", "--json"])
        .write_stdin("lib.go\nnew_test.go\n")
        .assert()
        .code(0);
    let selection: Value = serde_json::from_slice(&explicit.get_output().stdout).unwrap();
    assert_eq!(
        selection["data"]["unmapped_test_files"],
        json!(["new_test.go"])
    );
    let single = f.json(&[
        "affected-tests",
        "file:lib.go",
        "--edge-kind",
        "imports",
        "--depth",
        "1",
    ]);
    assert_eq!(single["data"]["file_paths"], json!(["direct_test.go"]));
    f.cli(&["affected-tests", "--paths-from", "-"])
        .write_stdin("lib.go\nnew_test.go\n")
        .assert()
        .code(0)
        .stdout(contains("go indirect_test.go"))
        .stdout(contains("depth=2 reached_from=lib.go"))
        .stdout(contains("unmapped file: new_test.go"))
        .stdout(contains(r#""runner":"go""#));
}

// The Python worker requires POSIX.
#[cfg(unix)]
#[test]
fn python_changes_reach_tests_through_conftest() {
    let f = Fixture::empty();
    for (path, source) in [
        ("app/db.py", "def connect(): return 'db'\n"),
        (
            "tests/conftest.py",
            "import pytest\nfrom app.db import connect\n@pytest.fixture\ndef db(): return connect()\n",
        ),
        ("tests/test_db.py", "def test_db(db): assert db == 'db'\n"),
        ("tests/unit/view_test.py", "def test_view(db): assert db\n"),
        ("tests/unit/helper.py", "def build(): return 1\n"),
        ("tests/unit/unreadable.py", "def test_view(:\n"),
        ("test_other.py", "def test_other(): pass\n"),
    ] {
        let path = f.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    f.cli(&["scan", "--json"])
        .env_remove("DEPGRAPH_PYTHON_WORKER")
        .assert()
        .code(0);
    for (selector, depth) in [("path:app/db.py", 2), ("path:tests/conftest.py", 1)] {
        let result = f.json(&["affected-tests", selector]);
        let data = &result["data"];
        assert_eq!(data["complete"], true);
        assert_eq!(
            data["file_paths"],
            json!([
                "tests/test_db.py",
                "tests/unit/unreadable.py",
                "tests/unit/view_test.py"
            ])
        );
        assert_eq!(
            data["run_hints"],
            json!([
                {"runner":"pytest","file_path":"tests/test_db.py"},
                {"runner":"pytest","file_path":"tests/unit/unreadable.py"},
                {"runner":"pytest","file_path":"tests/unit/view_test.py"}
            ])
        );
        let tests = data["tests"].as_array().unwrap();
        assert_eq!(tests.len(), 3);
        for test in tests {
            assert_eq!(test["match_reason"], "conftest");
            assert_eq!(test["depth"], depth);
        }
    }
}

#[test]
fn policy_gate_and_reports() {
    let f = Fixture::new();
    let args = ["policy", "before", "after"];
    let legacy = f.json(&args);
    assert_eq!(legacy["data"]["result"]["summary"]["warnings"], 1);
    let json = f
        .cli(&args)
        .args(["--format", "json", "--fail-on", "error"])
        .assert()
        .code(0);
    assert_eq!(
        serde_json::from_slice::<Value>(&json.get_output().stdout).unwrap(),
        legacy
    );
    f.cli(&args).args(["--fail-on", "info"]).assert().code(1);
    let gated = f
        .cli(&args)
        .args(["--fail-on", "warning", "--json"])
        .assert()
        .code(1);
    let gated: Value = serde_json::from_slice(&gated.get_output().stdout).unwrap();
    assert_eq!(gated["data"]["result"]["exit_code"], 1);
    assert_eq!(legacy["data"]["result"]["exit_code"], 0);
    let sarif = f
        .cli(&args)
        .args(["--fail-on", "warning", "--format", "sarif"])
        .assert()
        .code(1);
    let report: Value = serde_json::from_slice(&sarif.get_output().stdout).unwrap();
    assert_eq!(report["version"], "2.1.0");
    assert_eq!(report["runs"][0]["results"][0]["ruleId"], "boundary");
    assert_eq!(report["runs"][0]["results"][0]["level"], "warning");
    f.cli(&args)
        .args(["--format", "html"])
        .assert()
        .code(0)
        .stdout(contains("<!doctype html>"))
        .stdout(contains("boundary"));
    f.cli(&args)
        .args(["--format", "markdown"])
        .assert()
        .code(0)
        .stdout(contains("## depgraph · ポリシー違反"))
        .stdout(contains("boundary"));
}

#[test]
fn suppressed_warnings_pass_and_are_omitted_from_sarif() {
    let f = Fixture::new();
    let suppression = r#"
[[policy.suppressions]]
id = "waiver"
rule_id = "boundary"
reason = "private justification"
scope = {profiles = {include = [{match="exact", value="go:test"}], exclude=[]}}
"#;
    fs::write(
        f.root.join(".depgraph.toml"),
        format!("{POLICY}{suppression}"),
    )
    .unwrap();
    let args = ["policy", "before", "current", "--fail-on", "warning"];
    let output = f.json(&args);
    assert_eq!(output["data"]["result"]["summary"]["suppressed"], 1);
    let sarif = f.cli(&args).args(["--format", "sarif"]).assert().code(0);
    let report: Value = serde_json::from_slice(&sarif.get_output().stdout).unwrap();
    assert_eq!(report["runs"][0]["results"], json!([]));
    let html = f.cli(&args).args(["--format", "html"]).assert().code(0);
    let text = std::str::from_utf8(&html.get_output().stdout).unwrap();
    assert!(text.contains("waiver"));
    assert!(!text.contains("private justification"));
}

#[test]
fn audit_reports_share_the_existing_audit_command() {
    let f = Fixture::new();
    let args = ["audit", "--changed", "HEAD"];
    let legacy = f.json(&args);
    let json = f.cli(&args).args(["--format", "json"]).assert().code(0);
    assert_eq!(
        serde_json::from_slice::<Value>(&json.get_output().stdout).unwrap(),
        legacy
    );
    let sarif = f
        .cli(&["health"])
        .args(args)
        .args(["--format", "sarif"])
        .assert()
        .code(0);
    let report: Value = serde_json::from_slice(&sarif.get_output().stdout).unwrap();
    assert_eq!(report["version"], "2.1.0");
    assert_eq!(report["runs"][0]["tool"]["driver"]["name"], "depgraph");
    let results = report["runs"][0]["results"].as_array().unwrap();
    assert_eq!(json!(results.len()), legacy["total_items"]);
}

#[cfg(unix)]
fn go_worker(f: &Fixture) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let worker = f.store.with_file_name("go-worker");
    let mut script = String::from(
        r#"#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
    case "$1" in
        --root) root="$2"; shift 2 ;;
        --scan-id) scan="$2"; shift 2 ;;
        *) shift ;;
    esac
done
cat <<EVENTS
"#,
    );
    for event in events("$root", "$scan", false) {
        script.push_str(&format!("{event}\n"));
    }
    script.push_str("EVENTS\n");
    fs::write(&worker, script).unwrap();
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
    worker
}

#[cfg(unix)]
#[test]
fn scan_gate_preserves_the_completed_warning_snapshot() {
    let f = Fixture::new();
    let worker = go_worker(&f);
    let scan = || {
        let mut cmd = f.cli(&["scan", "--json", "--no-cache"]);
        cmd.env("DEPGRAPH_GO_WORKER", &worker);
        cmd
    };
    scan().assert().code(0);
    let failed = scan().args(["--fail-on", "warning"]).assert().code(1);
    let report: Value = serde_json::from_slice(&failed.get_output().stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert_eq!(report["exit_code"], 1);
    assert_eq!(report["policy"]["summary"]["warnings"], 1);
    assert_eq!(
        f.json(&["impact", "file:lib.go"])["scan_id"],
        report["scan_id"]
    );
    scan().args(["--fail-on", "error"]).assert().code(0);
}

#[test]
fn impact_partial_results_are_opt_in_and_never_cached() {
    let f = Fixture::new();
    let paths = f._temp.path().join("paths.txt");
    fs::write(&paths, "lib.go\n").unwrap();
    for source in [
        &["file:lib.go"][..],
        &["--changed", "HEAD"],
        &["file:lib.go", "--changed", "HEAD"],
        &["--paths-from", paths.to_str().unwrap()],
    ] {
        let mut args = vec!["impact", "--max-nodes", "1"];
        args.extend_from_slice(source);
        f.cli(&args).assert().code(3);
        let mut partial = args.clone();
        partial.push("--allow-partial");
        let json = f.json(&partial);
        let data = &json["data"];
        assert_eq!(data["complete"], false);
        assert_eq!(data["impacts"].as_array().unwrap().len(), 1);
        assert_eq!(data["impacts"][0]["node"]["id"], "lib.go");
        assert_eq!(data["impacts"][0]["depth"], 0);
        assert!(
            data["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "impact_node_limit_reached")
        );
        f.cli(&partial)
            .assert()
            .code(0)
            .stdout(contains("partial result: traversal stopped"));
        f.cli(&args).assert().code(3);
    }
    assert_eq!(
        Store::open_read_only(&f.store)
            .unwrap()
            .impact_query_cache_entry_count()
            .unwrap(),
        0
    );
    assert_eq!(
        f.json(&["impact", "file:lib.go", "--allow-partial"]),
        f.json(&["impact", "file:lib.go"])
    );
}

#[test]
fn incomplete_focus_search_leaves_impact_unknown() {
    let f = Fixture::new();
    f.cli(&[
        "impact",
        "file:mid.go",
        "--changed",
        "HEAD",
        "--max-nodes",
        "1",
        "--allow-partial",
    ])
    .assert()
    .code(0)
    .stdout(contains("impacted=unknown complete=false"));
}

#[test]
fn impact_reports_show_edge_limit_and_partial_status() {
    let f = Fixture::new();
    for format in ["markdown", "html"] {
        f.cli(&[
            "impact",
            "--changed",
            "HEAD",
            "--max-edges",
            "1",
            "--allow-partial",
            "--format",
            format,
        ])
        .assert()
        .code(0)
        .stdout(contains("部分結果"))
        .stdout(contains("impact traversal stopped after 1 unique edges"));
    }
}

#[test]
fn strict_browser_scan_rejects_incomplete_default_matrix() {
    let f = Fixture::empty();
    fs::write(f.root.join("package.json"), r#"{"name":"demo"}"#).unwrap();
    fs::write(f.root.join("main.ts"), "export const kept = 1;\n").unwrap();
    let run = f
        .cli(&["scan", "--strict", "--profile", "browser", "--json"])
        .assert()
        .code(1);
    let report: Value = serde_json::from_slice(&run.get_output().stdout).unwrap();
    assert_eq!(report["status"], "policy_failed");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "default-profile-matrix-incomplete"
    );
    assert_eq!(report["diagnostics"][0]["severity"], "error");
}

fn check_source_exclusion(
    adapter: AdapterKind,
    manifest: (&str, &str),
    kept: (&str, &str),
    excluded: (&str, &str),
) {
    let f = Fixture::empty();
    for (path, contents) in [manifest, kept, excluded] {
        let file = f.root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, contents).unwrap();
    }
    let planned = |args: &[&str]| {
        let plan = f.json(&[&["scan", "--plan"][..], args].concat());
        plan["units"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|unit| unit["source_paths"].as_array().unwrap())
            .map(|path| path.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let args = ["--exclude", "fixtures/**"];
    let baseline = planned(&[]);
    assert!(baseline.iter().any(|path| path == excluded.0));
    assert_eq!(planned(&args), [kept.0]);

    // cargo test -p depgraph-cli 単独では他言語のワーカーはビルドされない。
    // cargo xtask build 後は各実ワーカーが Store に出力したファイルも照合する。
    if let Err(error) = locate_worker(adapter) {
        eprintln!("skipping {} worker output check: {error}", adapter.name());
        return;
    }
    let graph_files = |args: &[&str]| {
        let report = f.json(&[&["scan", "--no-cache"][..], args].concat());
        let graph = Store::open(&f.store)
            .unwrap()
            .load_snapshot(report["scan_id"].as_str().unwrap())
            .unwrap();
        graph
            .nodes
            .into_iter()
            .filter(|node| node.kind == "file")
            .map(|node| node.display_name)
            .collect::<Vec<_>>()
    };
    let baseline = graph_files(&[]);
    assert!(baseline.iter().any(|path| path == kept.0));
    assert!(baseline.iter().any(|path| path == excluded.0));
    let filtered = graph_files(&args);
    assert!(filtered.iter().any(|path| path == kept.0));
    assert!(!filtered.iter().any(|path| path == excluded.0));
    fs::write(
        f.root.join(".depgraph.toml"),
        "[scan]\nexclude = ['fixtures/**']\n",
    )
    .unwrap();
    let configured = graph_files(&[]);
    assert!(configured.iter().any(|path| path == kept.0));
    assert!(!configured.iter().any(|path| path == excluded.0));
}

#[test]
fn scan_excludes_go_source_from_plan_and_graph() {
    check_source_exclusion(
        AdapterKind::Go,
        ("go.mod", "module demo.test/dg\n\ngo 1.26.1\n"),
        ("app.go", "package app\nfunc Kept() {}\n"),
        ("fixtures/demo.go", "package demo\nfunc Excluded() {}\n"),
    );
}

#[test]
fn scan_excludes_rust_source_from_plan_and_graph() {
    check_source_exclusion(
        AdapterKind::Rust,
        (
            "Cargo.toml",
            "[package]\nname='demo'\nversion='0.1.0'\nedition='2024'\n",
        ),
        ("src/lib.rs", "pub fn kept() {}\n"),
        ("fixtures/demo.rs", "pub fn excluded() {}\n"),
    );
}

#[test]
fn scan_excludes_web_source_from_plan_and_graph() {
    check_source_exclusion(
        AdapterKind::Web,
        ("package.json", r#"{"name":"demo","version":"1.0.0"}"#),
        ("main.ts", "export const kept = 1;\n"),
        ("fixtures/demo.ts", "export const excluded = 1;\n"),
    );
}

#[test]
fn scan_rejects_invalid_selectors_and_config() {
    let f = Fixture::new();
    f.cli(&["scan", "--exclude", "["]).assert().code(2);
    f.cli(&["scan", "--exclude", "../fixtures/**"])
        .assert()
        .code(2);
    f.cli(&["scan", "--plan", "--exclude", "/tmp/**"])
        .assert()
        .code(2);
    f.cli(&["scan", "--profile", "go", "--profile", "missing"])
        .assert()
        .code(2)
        .stderr(contains("unknown scan --profile"));
    f.cli(&["scan", "--profile", "python"]).assert().code(2);
    f.cli(&["scan", "--profile", "security policy"])
        .assert()
        .code(2);
    f.cli(&["scan", "--exclude", "../security policy"])
        .assert()
        .code(2);
    fs::write(f.root.join(".depgraph.toml"), "[scan]\nexclude=['[']\n").unwrap();
    f.cli(&["scan"]).assert().code(2);
}

#[cfg(unix)]
#[test]
fn scan_combines_exclusions_and_recomputes_the_python_snapshot() {
    let f = Fixture::new();
    fs::write(
        f.root.join(".depgraph.toml"),
        "[scan]\nexclude=['*.go', 'go.mod', 'testdata/**']\n",
    )
    .unwrap();
    fs::create_dir(f.root.join("fixtures")).unwrap();
    fs::create_dir(f.root.join("testdata")).unwrap();
    for file in [
        "app.py",
        "fixtures/demo.py",
        "testdata/extra.py",
        "local.py",
    ] {
        fs::write(f.root.join(file), "value = 1\n").unwrap();
    }
    let scan = |args: &[&str], hit: bool| {
        let run = f
            .cli(&["scan", "--json"])
            .args(args)
            .env_remove("DEPGRAPH_PYTHON_WORKER")
            .assert()
            .code(0);
        let out: Value = serde_json::from_slice(&run.get_output().stdout).unwrap();
        let events = out["cache_events"].as_array().unwrap();
        assert!(
            events.iter().any(|event| event["layer"] == "semantic"
                && event["outcome"] == if hit { "hit" } else { "stored" }),
            "{events:?}"
        );
        let graph = Store::open(&f.store)
            .unwrap()
            .load_snapshot(out["scan_id"].as_str().unwrap())
            .unwrap();
        let mut paths: Vec<_> = graph
            .nodes
            .into_iter()
            .filter(|node| node.kind == "file")
            .map(|node| node.display_name)
            .collect();
        paths.sort();
        paths
    };
    assert_eq!(scan(&[], false), ["app.py", "fixtures/demo.py", "local.py"]);
    let args = ["--exclude", "fixtures/**", "--exclude", "local.py"];
    assert_eq!(scan(&args, false), ["app.py"]);
    assert_eq!(
        scan(&["--exclude", "fixtures", "--exclude", "local.py"], false),
        ["app.py"]
    );
    fs::write(f.root.join("fixtures/demo.py"), "changed = True\n").unwrap();
    assert_eq!(scan(&args, true), ["app.py"]);
    assert_eq!(
        scan(&["--exclude", "local.py"], false),
        ["app.py", "fixtures/demo.py"]
    );
}

#[cfg(unix)]
#[test]
fn scan_selects_only_requested_profiles_with_cli_under_root() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let worker = go_worker(&f);
    let binary = f.root.join("depgraph");
    fs::copy(env!("CARGO_BIN_EXE_depgraph"), &binary).unwrap();
    let marker = f.root.join("executed");
    let script = f.root.join("app.py");
    fs::write(&script, format!("open({marker:?}, 'w').close()\n")).unwrap();
    let fake = f.root.join("python3");
    fs::write(
        &fake,
        format!("#!/bin/sh\ntouch '{0}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let path =
        std::env::join_paths(std::iter::once(f.root.clone()).chain(std::env::split_paths(&path)))
            .unwrap();
    let scan = || {
        let mut cmd = Command::new(&binary);
        cmd.current_dir(&f.root)
            .arg("--store")
            .arg(&f.store)
            .args(["scan", "--json"])
            .env("PATH", &path)
            .env("DEPGRAPH_GO_WORKER", &worker)
            .env_remove("DEPGRAPH_PYTHON_WORKER");
        cmd
    };
    let languages = |args: &[&str]| {
        let run = scan().args(args).assert().code(0);
        let report: Value = serde_json::from_slice(&run.get_output().stdout).unwrap();
        let graph = Store::open(&f.store)
            .unwrap()
            .load_snapshot(report["scan_id"].as_str().unwrap())
            .unwrap();
        let mut result: Vec<_> = graph
            .profiles
            .into_iter()
            .map(|profile| profile.language)
            .collect();
        result.sort();
        result
    };
    assert_eq!(languages(&[]), ["go", "python"]);
    assert_eq!(languages(&["--profile", "python"]), ["python"]);
    assert_eq!(languages(&["--profile", "go"]), ["go"]);
    assert_eq!(
        languages(&["--profile", "go", "--profile", "python"]),
        ["go", "python"]
    );
    scan()
        .env("DEPGRAPH_PYTHON_WORKER", &script)
        .assert()
        .code(4);
    assert!(!marker.exists());
}
