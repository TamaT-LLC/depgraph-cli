use assert_cmd::Command;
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
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let store = temp.path().join("graph.db");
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
        .stdout(contains("unmapped test: new_test.go"))
        .stdout(contains(r#""runner":"go""#));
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
#[test]
fn scan_gate_preserves_the_completed_warning_snapshot() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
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
