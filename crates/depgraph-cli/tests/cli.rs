use std::{
    fs,
    path::{Path, PathBuf},
};

use assert_cmd::Command;
use depgraph_core::service::{
    DepgraphCapabilitySet, DepgraphService, DepgraphServiceConfig, DepgraphServiceLimits,
    SnapshotLocator,
};
use predicates::prelude::*;
use serde_json::json;

#[cfg(unix)]
#[test]
fn version_survives_a_windows_sized_process_stack() {
    let binary = Command::cargo_bin("depgraph").unwrap();
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg("ulimit -s 1024 || exit 1; exec \"$1\" --version")
        .arg("depgraph-stack-probe")
        .arg(binary.get_program())
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("depgraph {}\n", env!("CARGO_PKG_VERSION"))
    );
}

fn run_git(root: &std::path::Path, arguments: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?}: {}",
        arguments,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn seed_safe_rust_scan(
    store_path: &std::path::Path,
    root: &std::path::Path,
    app_manifest_path: &str,
) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store.start_scan("safe-rust-scan", root, false).unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 0,
        "resolved": 0,
        "candidates": 0,
        "external": 0,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["syntax-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": "safe-rust-scan",
            "adapter": "rust",
            "adapter_version": "0.1.0",
            "seq": seq
        })
    };
    let mut events = Vec::new();
    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    events.push(started);
    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "rust:safe",
        "language": "rust",
        "features": [],
        "environment": {},
        "properties": {"project_code_executed": false}
    });
    events.push(profile);
    for (seq, node) in [
        json!({
            "id": "package:app", "kind": "package_instance", "locator": "cargo:app@0.1.0",
            "display_name": "supervisor-fixture",
            "properties": {
                "ecosystem": "cargo", "name": "supervisor-fixture", "version": "0.1.0",
                "manifest_path": app_manifest_path, "safe_marker": "preserved"
            }
        }),
        json!({
            "id": "package:macro", "kind": "package_instance", "locator": "cargo:fixture-macro@0.1.0",
            "display_name": "fixture-macro",
            "properties": {
                "ecosystem": "cargo", "name": "fixture-macro", "version": "0.1.0",
                "manifest_path": "macro/Cargo.toml"
            }
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = common("node_upsert", seq as u64 + 3);
        event["node"] = node;
        events.push(event);
    }
    let mut profile_completed = common("profile_completed", 5);
    profile_completed["profile_id"] = json!("rust:safe");
    profile_completed["coverage"] = coverage.clone();
    events.push(profile_completed);
    let mut completed = common("scan_completed", 6);
    completed["coverage"] = coverage;
    events.push(completed);
    for event in &events {
        store.ingest_event(event).unwrap();
    }
    store
        .finish_scan("safe-rust-scan", "completed", None, true)
        .unwrap();
}

fn seed_runtime_trace_snapshot(store_path: &Path, root: &Path) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision("runtime-base", root, false, Some("abc123"))
        .unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 1,
        "resolved": 1,
        "candidates": 0,
        "external": 0,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["syntax-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": "runtime-base",
            "adapter": "fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };
    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();

    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "profile:web",
        "language": "typescript",
        "target": "server",
        "features": ["next"],
        "environment": {"mode":"production"},
        "source_revision": "abc123",
        "properties": {}
    });
    store.ingest_event(&profile).unwrap();

    for (offset, node) in [
        json!({
            "id":"workspace:web",
            "kind":"workspace",
            "locator":"workspace://repository:test",
            "display_name":"fixture",
            "properties":{"repository_identity":"repository:test"}
        }),
        json!({
            "id":"file:server",
            "kind":"file",
            "locator":"file://src/server.ts",
            "display_name":"server.ts",
            "properties":{"path":"src/server.ts"}
        }),
        json!({
            "id":"route:users",
            "kind":"route",
            "locator":"framework-route:/api/users",
            "display_name":"/api/users",
            "properties":{}
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = common("node_upsert", offset as u64 + 3);
        event["node"] = node;
        store.ingest_event(&event).unwrap();
    }
    let evidence = json!([{
        "kind":"source","extractor":"fixture","extractor_version":"1.0",
        "path":"src/server.ts","start_line":1,"start_column":1,
        "end_line":1,"end_column":8,"detail":"static dependency","properties":{}
    }]);
    let mut site = common("dependency_site", 6);
    site["site"] = json!({
        "id":"site:static","source":"file:server","kind":"import",
        "specifier":"framework-route:/api/users","resolution_status":"resolved",
        "target_ids":["route:users"],"profile_id":"profile:web",
        "condition":{"op":"true"},"precision":"exact","reason":null,
        "evidence":evidence
    });
    store.ingest_event(&site).unwrap();
    let mut edge = common("edge_upsert", 7);
    edge["edge"] = json!({
        "id":"edge:static","source":"file:server","target":"route:users",
        "kind":"imports","site_id":"site:static","phase":"source",
        "environment":"production","profile_id":"profile:web",
        "condition":{"op":"true"},"resolution_status":"resolved",
        "precision":"exact","generated":false,"evidence":evidence
    });
    store.ingest_event(&edge).unwrap();
    let mut profile_completed = common("profile_completed", 8);
    profile_completed["profile_id"] = json!("profile:web");
    profile_completed["coverage"] = coverage.clone();
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = common("scan_completed", 9);
    completed["coverage"] = coverage;
    store.ingest_event(&completed).unwrap();
    store
        .finish_scan("runtime-base", "completed", None, true)
        .unwrap();
}

fn seed_bounded_query_snapshot(store_path: &Path, root: &Path) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision("query-base", root, false, Some("query-revision"))
        .unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 2,
        "resolved": 2,
        "candidates": 0,
        "external": 0,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["syntax-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": "query-base",
            "adapter": "fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };
    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();

    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "profile:web",
        "language": "typescript",
        "target": "server",
        "features": [],
        "environment": {"mode":"production"},
        "source_revision": "query-revision",
        "properties": {}
    });
    store.ingest_event(&profile).unwrap();

    for (offset, node) in [
        json!({
            "id":"workspace:apps",
            "kind":"workspace",
            "locator":"workspace://apps",
            "display_name":"apps",
            "properties":{"path":"apps"}
        }),
        json!({
            "id":"workspace:services",
            "kind":"workspace",
            "locator":"workspace://services",
            "display_name":"services",
            "properties":{"path":"services"}
        }),
        json!({
            "id":"file:client",
            "kind":"file",
            "locator":"file://apps/client.ts",
            "display_name":"client.ts",
            "properties":{"path":"apps/client.ts","workspace_id":"workspace:apps"}
        }),
        json!({
            "id":"file:server",
            "kind":"file",
            "locator":"file://services/server.ts",
            "display_name":"server.ts",
            "properties":{"path":"services/server.ts","workspace_id":"workspace:services"}
        }),
        json!({
            "id":"route:users",
            "kind":"route",
            "locator":"framework-route:/api/users",
            "display_name":"/api/users",
            "properties":{"workspace_id":"workspace:services"}
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = common("node_upsert", offset as u64 + 3);
        event["node"] = node;
        store.ingest_event(&event).unwrap();
    }

    let condition = json!({
        "op":"all",
        "conditions":[{"op":"eq","key":"mode","value":"production"}]
    });
    let client_evidence = json!([{
        "kind":"source","extractor":"fixture","extractor_version":"1.0",
        "path":"apps/client.ts","start_line":1,"start_column":1,
        "end_line":1,"end_column":16,"detail":"private client detail","properties":{"private":true}
    }]);
    let mut client_site = common("dependency_site", 8);
    client_site["site"] = json!({
        "id":"site:client-server","source":"file:client","kind":"call",
        "specifier":"services/server","resolution_status":"resolved",
        "target_ids":["file:server"],"profile_id":"profile:web",
        "condition":condition,"precision":"exact","reason":"workspace-call",
        "evidence":client_evidence
    });
    store.ingest_event(&client_site).unwrap();
    let mut client_edge = common("edge_upsert", 9);
    client_edge["edge"] = json!({
        "id":"edge:client-server","source":"file:client","target":"file:server",
        "kind":"calls","site_id":"site:client-server","phase":"semantic",
        "environment":"production","profile_id":"profile:web",
        "condition":condition,"resolution_status":"resolved",
        "precision":"exact","generated":false,"evidence":client_evidence
    });
    store.ingest_event(&client_edge).unwrap();

    let server_evidence = json!([{
        "kind":"source","extractor":"fixture","extractor_version":"1.0",
        "path":"services/server.ts","start_line":2,"start_column":1,
        "end_line":2,"end_column":20,"detail":"private server detail","properties":{"private":true}
    }]);
    let mut server_site = common("dependency_site", 10);
    server_site["site"] = json!({
        "id":"site:server-route","source":"file:server","kind":"import",
        "specifier":"framework-route:/api/users","resolution_status":"resolved",
        "target_ids":["route:users"],"profile_id":"profile:web",
        "condition":condition,"precision":"exact","reason":null,
        "evidence":server_evidence
    });
    store.ingest_event(&server_site).unwrap();
    let mut server_edge = common("edge_upsert", 11);
    server_edge["edge"] = json!({
        "id":"edge:server-route","source":"file:server","target":"route:users",
        "kind":"imports","site_id":"site:server-route","phase":"source",
        "environment":"production","profile_id":"profile:web",
        "condition":condition,"resolution_status":"resolved",
        "precision":"exact","generated":false,"evidence":server_evidence
    });
    store.ingest_event(&server_edge).unwrap();

    let mut profile_completed = common("profile_completed", 12);
    profile_completed["profile_id"] = json!("profile:web");
    profile_completed["coverage"] = coverage.clone();
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = common("scan_completed", 13);
    completed["coverage"] = coverage;
    store.ingest_event(&completed).unwrap();
    store
        .finish_scan("query-base", "completed", None, true)
        .unwrap();
}

const BOUNDED_QUERY_CLI_FIXTURE: &str = r#"MATCH p = (source:"file")-["calls"|"imports"*1..2]->(target:"route")
WHERE EVERY edge IN EDGES(p) SATISFIES
        edge.profile_id = "profile:web"
        AND edge.phase IN ["semantic", "source"]
        AND edge.condition STARTS WITH "mode"
  AND SOME site IN SITES(p) SATISFIES
        site.specifier STARTS WITH "services/"
  AND SOME evidence IN EVIDENCE(p) SATISFIES
        evidence.path STARTS WITH "apps/"
  AND source.locator STARTS WITH "file://apps/"
RETURN source.id, target.id, p
ORDER BY source.id, target.id, p ASC
LIMIT 10"#;

#[test]
fn bounded_query_cli_is_read_only_canonical_and_filters_closed_evidence() {
    let root = tempfile::tempdir().unwrap();
    let other_checkout = tempfile::tempdir().unwrap();
    let store_path = root.path().join("query.sqlite");
    seed_bounded_query_snapshot(&store_path, root.path());
    let before = fs::read(&store_path).unwrap();

    let _writer_lock = depgraph_core::acquire_store_writer_lock(&store_path).unwrap();
    let first = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query", "--query", BOUNDED_QUERY_CLI_FIXTURE, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let second = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(other_checkout.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query", "--query", BOUNDED_QUERY_CLI_FIXTURE, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(first, second);
    let selected = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args([
            "--scan-id",
            "query-base",
            "query",
            "--query",
            BOUNDED_QUERY_CLI_FIXTURE,
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(first, selected);
    let rendered = String::from_utf8(first).unwrap();
    let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(rendered.trim(), depgraph_protocol::canonical_json(&value));
    assert_eq!(value["schema_version"], "bounded-query-result-v1");
    assert_eq!(value["complete"], true);
    assert_eq!(value["rows"].as_array().unwrap().len(), 1);
    assert_eq!(value["rows"][0][0], "file:client");
    assert_eq!(value["rows"][0][1], "route:users");
    assert_eq!(
        value["rows"][0][2]["nodes"][0]["locator"],
        "file://apps/client.ts"
    );
    assert_eq!(
        value["rows"][0][2]["nodes"][1]["locator"],
        "file://services/server.ts"
    );
    assert_eq!(value["rows"][0][2]["edges"].as_array().unwrap().len(), 2);
    assert_eq!(value["rows"][0][2]["edges"][0]["profile_id"], "profile:web");
    assert_eq!(value["rows"][0][2]["edges"][0]["phase"], "semantic");
    assert_eq!(value["rows"][0][2]["edges"][1]["phase"], "source");
    assert_eq!(value["rows"][0][2]["sites"][0]["id"], "site:client-server");
    assert_eq!(value["rows"][0][2]["evidence"][0]["path"], "apps/client.ts");
    assert!(
        value["result_digest"]
            .as_str()
            .unwrap()
            .starts_with("bounded-query-result:sha256:")
    );
    assert!(!rendered.contains("private client detail"));
    assert!(!rendered.contains("\"properties\""));
    assert_eq!(fs::read(&store_path).unwrap(), before);
    drop(_writer_lock);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let original = fs::metadata(&store_path).unwrap().permissions();
        let mut read_only = original.clone();
        read_only.set_mode(0o444);
        fs::set_permissions(&store_path, read_only).unwrap();
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .arg("--store")
            .arg(&store_path)
            .args(["query", "--query", BOUNDED_QUERY_CLI_FIXTURE, "--json"])
            .assert()
            .success();
        fs::set_permissions(&store_path, original).unwrap();
    }

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query", "--query", BOUNDED_QUERY_CLI_FIXTURE])
        .assert()
        .success()
        .stdout(predicate::str::contains("query: complete"))
        .stdout(predicate::str::contains("source.id: \"file:client\""))
        .stdout(predicate::str::contains("\"owner_type\":\"edge\""))
        .stdout(predicate::str::contains(
            "result: bounded-query-result:sha256:",
        ));
}

#[test]
fn bounded_query_file_explain_and_failure_exit_contracts_are_stable() {
    let root = tempfile::tempdir().unwrap();
    let store_path = root.path().join("query.sqlite");
    seed_bounded_query_snapshot(&store_path, root.path());
    fs::write(
        root.path().join("query.depgraph"),
        BOUNDED_QUERY_CLI_FIXTURE,
    )
    .unwrap();

    let explain = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query", "--file", "query.depgraph", "--explain", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let explain = String::from_utf8(explain).unwrap();
    let plan: serde_json::Value = serde_json::from_str(&explain).unwrap();
    assert_eq!(explain.trim(), depgraph_protocol::canonical_json(&plan));
    assert_eq!(plan["schema_version"], "bounded-query-plan-v1");
    assert_eq!(plan["admitted"], true);
    assert!(
        plan["plan_digest"]
            .as_str()
            .unwrap()
            .starts_with("bounded-query-plan:sha256:")
    );
    let redacted_shape = depgraph_protocol::canonical_json(&plan["redacted_typed_ast_shape"]);
    assert!(!redacted_shape.contains("profile:web"));
    assert!(!redacted_shape.contains("src/"));

    let empty = r#"MATCH p = (source:"missing")-["imports"*1..1]->(target:"route")
                    RETURN target.id LIMIT 1"#;
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query", "--query", empty, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"complete\":true"))
        .stdout(predicate::str::contains("\"rows\":[]"));

    let existential_terms = (0..16)
        .map(|index| {
            format!(
                "SOME evidence{index} IN EVIDENCE(p) SATISFIES evidence{index}.kind = \"source\""
            )
        })
        .collect::<Vec<_>>()
        .join(" AND ");
    let rejected = format!(
        "MATCH p = (source:\"file\")-[\"imports\"*1..8]->(target:\"route\") \
         WHERE {existential_terms} RETURN target.id LIMIT 1"
    );
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query", "--query", &rejected])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("query_plan_budget_exceeded"))
        .stdout(predicate::str::is_empty());

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args([
            "query",
            "--query",
            r#"MATCH p = (source)-["imports"*1..1]->(target)
               WHERE source.unknown = "x" RETURN target.id LIMIT 1"#,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("query_field_unknown"));

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(root.path().join("missing.sqlite"))
        .args(["query", "--query", BOUNDED_QUERY_CLI_FIXTURE])
        .assert()
        .code(3)
        .stdout(predicate::str::is_empty());

    {
        let mut store = depgraph_store::Store::open(&store_path).unwrap();
        store
            .start_scan("failed-query-scan", root.path(), false)
            .unwrap();
        store
            .finish_scan(
                "failed-query-scan",
                "failed",
                Some("fixture failure"),
                false,
            )
            .unwrap();
    }
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args([
            "--scan-id",
            "failed-query-scan",
            "query",
            "--query",
            BOUNDED_QUERY_CLI_FIXTURE,
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("query_snapshot_unavailable"))
        .stdout(predicate::str::is_empty());

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args(["query"])
        .assert()
        .code(2);
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(&store_path)
        .args([
            "query",
            "--query",
            BOUNDED_QUERY_CLI_FIXTURE,
            "--file",
            "query.depgraph",
        ])
        .assert()
        .code(2);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            root.path().join("query.depgraph"),
            root.path().join("linked.depgraph"),
        )
        .unwrap();
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .arg("--store")
            .arg(&store_path)
            .args(["query", "--file", "linked.depgraph"])
            .assert()
            .code(4)
            .stderr(predicate::str::contains("query_file_symlink_rejected"));
    }

    let credential = r#"MATCH p = (source)-["imports"*1..1]->(target)
                        WHERE source.id = "token=abcdefghijklmnopqrstuvwxyz123456"
                        RETURN target.id LIMIT 1"#;
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .arg("--store")
        .arg(root.path().join("must-not-be-opened.sqlite"))
        .args(["query", "--query", credential])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("query_literal_credential_shape"))
        .stderr(predicate::str::contains("abcdefghijklmnopqrstuvwxyz").not());
}

fn seed_cli_diff_snapshot(
    store_path: &std::path::Path,
    root: &std::path::Path,
    scan_id: &str,
    name: &str,
    target: bool,
) -> String {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    let git_revision = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|revision| revision.trim().to_ascii_lowercase());
    let source_revision =
        git_revision
            .as_deref()
            .unwrap_or(if target { "revision-2" } else { "revision-1" });
    store
        .start_scan_with_revision(scan_id, root, false, Some(source_revision))
        .unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 1,
        "resolved": if target { 0 } else { 1 },
        "candidates": 0,
        "external": 0,
        "unresolved": if target { 1 } else { 0 },
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["syntax-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };
    let mut events = Vec::new();
    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    events.push(started);
    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "fixture:safe",
        "language": "go",
        "features": [],
        "environment": {"version": if target { 2 } else { 1 }},
        "properties": {}
    });
    events.push(profile);
    let shared = json!({
        "id": "file:shared",
        "kind": "file",
        "locator": "file:src/shared.go",
        "display_name": "src/shared.go",
        "properties": {"path": "src/shared.go", "version": if target { 2 } else { 1 }}
    });
    let moved = if target {
        json!({
            "id": "file:new",
            "kind": "file",
            "locator": "file:src/new.go",
            "display_name": "src/new.go",
            "properties": {
                "path": "src/new.go",
                "package_locator": "go:example.test/fixture",
                "content_hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        })
    } else {
        json!({
            "id": "file:old",
            "kind": "file",
            "locator": "file:src/old.go",
            "display_name": "src/old.go",
            "properties": {
                "path": "src/old.go",
                "package_locator": "go:example.test/fixture",
                "content_hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        })
    };
    let symbol = if target {
        json!({
            "id": "symbol:added",
            "kind": "symbol",
            "locator": "go:fixture#Added",
            "display_name": "Added",
            "properties": {}
        })
    } else {
        json!({
            "id": "symbol:removed",
            "kind": "symbol",
            "locator": "go:fixture#Removed",
            "display_name": "Removed",
            "properties": {}
        })
    };
    let unknown = json!({
        "id": "unknown:missing",
        "kind": "unknown_target",
        "locator": "unknown:example.test/dependency",
        "display_name": "example.test/dependency",
        "properties": {}
    });
    for (offset, node) in [shared, moved, symbol, unknown].into_iter().enumerate() {
        let mut event = common("node_upsert", offset as u64 + 3);
        event["node"] = node;
        events.push(event);
    }
    let (site_id, edge_id, phase, status, target_id, path, line) = if target {
        (
            "site:new",
            "edge:new",
            "semantic",
            "unresolved",
            "unknown:missing",
            "src/new.go",
            7,
        )
    } else {
        (
            "site:old",
            "edge:old",
            "source",
            "resolved",
            "file:shared",
            "src/old.go",
            3,
        )
    };
    let evidence = json!([{
        "kind": if target { "semantic" } else { "source" },
        "extractor": "fixture",
        "extractor_version": "1.0",
        "path": path,
        "start_line": line,
        "start_column": 1,
        "end_line": line,
        "end_column": 8,
        "detail": if target { "unresolved import" } else { "resolved import" },
        "properties": {}
    }]);
    let mut site = common("dependency_site", 7);
    site["site"] = json!({
        "id": site_id,
        "source": if target { "file:new" } else { "file:old" },
        "kind": "import",
        "specifier": "example.test/dependency",
        "resolution_status": status,
        "target_ids": [target_id],
        "profile_id": "fixture:safe",
        "condition": {"op": "all", "conditions": []},
        "precision": "exact",
        "reason": if target { Some("package_not_found") } else { None::<&str> },
        "evidence": evidence
    });
    events.push(site);
    let mut edge = common("edge_upsert", 8);
    edge["edge"] = json!({
        "id": edge_id,
        "source": if target { "file:new" } else { "file:old" },
        "target": target_id,
        "kind": "imports",
        "site_id": site_id,
        "phase": phase,
        "environment": "host",
        "profile_id": "fixture:safe",
        "condition": {"op": "all", "conditions": []},
        "resolution_status": status,
        "precision": "exact",
        "generated": false,
        "evidence": evidence
    });
    events.push(edge);
    let mut profile_completed = common("profile_completed", 9);
    profile_completed["profile_id"] = json!("fixture:safe");
    profile_completed["coverage"] = coverage.clone();
    events.push(profile_completed);
    let mut completed = common("scan_completed", 10);
    completed["coverage"] = coverage;
    events.push(completed);
    for event in events {
        store.ingest_event(&event).unwrap();
    }
    store.finish_scan(scan_id, "completed", None, true).unwrap();
    let snapshot_id = store
        .snapshot_id_for_source("scan", scan_id)
        .unwrap()
        .unwrap();
    store.create_snapshot_name(name, &snapshot_id).unwrap();
    snapshot_id
}

fn seed_policy_snapshot(
    store_path: &std::path::Path,
    root: &std::path::Path,
    scan_id: &str,
    name: &str,
    remove_public_api: bool,
) -> String {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision(
            scan_id,
            root,
            false,
            Some(if remove_public_api {
                "policy-revision-2"
            } else {
                "policy-revision-1"
            }),
        )
        .unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": if remove_public_api { 0 } else { 1 },
        "resolved": if remove_public_api { 0 } else { 1 },
        "candidates": 0,
        "external": 0,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["syntax-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };
    let mut events = Vec::new();
    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    events.push(started);
    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "fixture:safe",
        "language": "go",
        "features": [],
        "environment": {"mode": "production"},
        "properties": {}
    });
    events.push(profile);
    let consumer = json!({
        "id": "symbol:consumer",
        "kind": "symbol",
        "locator": "go:fixture#Consumer",
        "display_name": "Consumer",
        "properties": {
            "profile_id": "fixture:safe",
            "source_path": "src/consumer.go",
            "source_span": {
                "start_line": 3,
                "start_column": 1,
                "end_line": 3,
                "end_column": 20
            }
        }
    });
    let public_api = json!({
        "id": "symbol:public-api",
        "kind": "symbol",
        "locator": "go:fixture#PublicAPI",
        "display_name": "PublicAPI",
        "properties": {
            "profile_id": "fixture:safe",
            "source_path": "src/public.go",
            "source_span": {
                "start_line": 5,
                "start_column": 1,
                "end_line": 5,
                "end_column": 24
            },
            "signature": "func PublicAPI() string"
        }
    });
    let mut seq = 3_u64;
    for node in std::iter::once(consumer).chain((!remove_public_api).then_some(public_api)) {
        let mut event = common("node_upsert", seq);
        event["node"] = node;
        events.push(event);
        seq += 1;
    }
    if !remove_public_api {
        let evidence = json!([{
            "kind": "source",
            "extractor": "fixture",
            "extractor_version": "1.0",
            "path": "src/consumer.go",
            "start_line": 3,
            "start_column": 1,
            "end_line": 3,
            "end_column": 20,
            "properties": {}
        }]);
        let mut site = common("dependency_site", seq);
        site["site"] = json!({
            "id": "site:consumer-public-api",
            "source": "symbol:consumer",
            "kind": "import",
            "specifier": "PublicAPI",
            "resolution_status": "resolved",
            "target_ids": ["symbol:public-api"],
            "profile_id": "fixture:safe",
            "condition": {"op": "all", "conditions": []},
            "precision": "exact",
            "evidence": evidence
        });
        events.push(site);
        seq += 1;
        let mut edge = common("edge_upsert", seq);
        edge["edge"] = json!({
            "id": "edge:consumer-public-api",
            "source": "symbol:consumer",
            "target": "symbol:public-api",
            "kind": "imports",
            "site_id": "site:consumer-public-api",
            "phase": "source",
            "environment": "host",
            "profile_id": "fixture:safe",
            "condition": {"op": "all", "conditions": []},
            "resolution_status": "resolved",
            "precision": "exact",
            "generated": false,
            "evidence": evidence
        });
        events.push(edge);
        seq += 1;
    }
    let mut profile_completed = common("profile_completed", seq);
    profile_completed["profile_id"] = json!("fixture:safe");
    profile_completed["coverage"] = coverage.clone();
    events.push(profile_completed);
    seq += 1;
    let mut completed = common("scan_completed", seq);
    completed["coverage"] = coverage;
    events.push(completed);
    for event in events {
        store.ingest_event(&event).unwrap();
    }
    store.finish_scan(scan_id, "completed", None, true).unwrap();
    let snapshot_id = store
        .snapshot_id_for_source("scan", scan_id)
        .unwrap()
        .unwrap();
    store.create_snapshot_name(name, &snapshot_id).unwrap();
    snapshot_id
}

fn seed_large_cli_diff_snapshot(
    store: &mut depgraph_store::Store,
    root: &std::path::Path,
    scan_id: &str,
    version: u64,
    node_count: usize,
) -> String {
    store
        .start_scan_with_revision(
            scan_id,
            root,
            false,
            Some(&format!("large-revision-{version}")),
        )
        .unwrap();
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };
    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 0,
        "resolved": 0,
        "candidates": 0,
        "external": 0,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["syntax-complete"],
        "reasons": []
    });
    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "fixture:large",
        "language": "go",
        "features": [],
        "environment": {},
        "properties": {}
    });
    store.ingest_event(&profile).unwrap();
    for index in (0..node_count).rev() {
        let mut node = common("node_upsert", (node_count - index) as u64 + 2);
        node["node"] = json!({
            "id": format!("file:{index:05}"),
            "kind": "file",
            "locator": format!("file:src/{index:05}.go"),
            "display_name": format!("src/{index:05}.go"),
            "properties": {"version": version}
        });
        store.ingest_event(&node).unwrap();
    }
    let mut profile_completed = common("profile_completed", node_count as u64 + 3);
    profile_completed["profile_id"] = json!("fixture:large");
    profile_completed["coverage"] = coverage.clone();
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = common("scan_completed", node_count as u64 + 4);
    completed["coverage"] = coverage;
    store.ingest_event(&completed).unwrap();
    store.finish_scan(scan_id, "completed", None, true).unwrap();
    store
        .snapshot_id_for_source("scan", scan_id)
        .unwrap()
        .unwrap()
}

#[test]
fn init_writes_only_the_versioned_config() {
    let root = tempfile::tempdir().unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["init", root.path().to_str().unwrap()])
        .assert()
        .success();
    let config = fs::read_to_string(root.path().join(".depgraph.toml")).unwrap();
    assert!(config.contains("schema_version = 1"));
    assert!(!root.path().join(".depgraph").exists());
}

#[test]
fn init_existing_config_is_a_usage_error_with_force_remediation() {
    let root = tempfile::tempdir().unwrap();
    let config_path = root.path().join(".depgraph.toml");
    fs::write(&config_path, "existing-canary\n").unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["init", root.path().to_str().unwrap()])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("already exists; use --force"));

    assert_eq!(
        fs::read_to_string(config_path).unwrap(),
        "existing-canary\n"
    );
}

#[test]
fn export_output_rejects_parent_traversal_outside_the_repository() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    let store = temporary.path().join("graph.sqlite");
    let outside = temporary.path().join("outside.json");
    fs::create_dir(&root).unwrap();
    seed_safe_rust_scan(&store, &root, "Cargo.toml");

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(&root)
        .args([
            "--store",
            store.to_str().unwrap(),
            "export",
            "--format",
            "json",
            "--output",
            "../outside.json",
        ])
        .assert()
        .code(2);
    assert!(!outside.exists());
}

#[test]
fn export_output_rejects_absolute_and_dot_component_paths() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    let store = temporary.path().join("graph.sqlite");
    let absolute_output = root.join("artifacts/absolute.json");
    let dot_output = root.join("artifacts/dot.json");
    fs::create_dir_all(root.join("artifacts")).unwrap();
    seed_safe_rust_scan(&store, &root, "Cargo.toml");

    for supplied in [absolute_output.to_str().unwrap(), "./artifacts/dot.json"] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(&root)
            .args([
                "--store",
                store.to_str().unwrap(),
                "export",
                "--format",
                "json",
                "--output",
                supplied,
            ])
            .assert()
            .code(2);
    }

    assert!(!absolute_output.exists());
    assert!(!dot_output.exists());
}

#[test]
fn partial_scan_export_output_rejects_parent_traversal_outside_the_repository() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    let store_path = temporary.path().join("graph.sqlite");
    let outside = temporary.path().join("outside.json");
    fs::create_dir(&root).unwrap();
    let mut store = depgraph_store::Store::open(&store_path).unwrap();
    store.start_scan("partial-export", &root, false).unwrap();
    for event in [
        json!({"event":"scan_started","protocol_version":"1.0","scan_id":"partial-export","adapter":"fixture","adapter_version":"1.0","seq":1,"root":root,"project_code_executed":false,"safe_mode":true}),
        json!({"event":"profile_declared","protocol_version":"1.0","scan_id":"partial-export","adapter":"fixture","adapter_version":"1.0","seq":2,"profile":{"id":"fixture:safe","language":"fixture","features":[],"environment":{},"properties":{}}}),
        json!({"event":"node_upsert","protocol_version":"1.0","scan_id":"partial-export","adapter":"fixture","adapter_version":"1.0","seq":3,"node":{"id":"file:partial","kind":"file","locator":"file://partial.rs","properties":{}}}),
    ] {
        store.ingest_event(&event).unwrap();
    }
    store
        .finish_scan("partial-export", "failed", Some("fixture failure"), false)
        .unwrap();
    drop(store);

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(&root)
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "--scan-id",
            "attempt:partial-export",
            "export",
            "--format",
            "json",
            "--output",
            "../outside.json",
        ])
        .assert()
        .code(2);
    assert!(!outside.exists());
}

#[test]
fn runtime_validate_matches_golden_trace_without_mutating_the_store() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_runtime_trace_snapshot(&store_path, root.path());
    let trace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../depgraph-core/tests/fixtures/runtime-trace-v1.golden.json");
    fs::copy(&trace, root.path().join("runtime-trace.json")).unwrap();

    let run = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "runtime",
                "validate",
                "--file",
                "runtime-trace.json",
                "--json",
            ])
            .output()
            .unwrap()
    };
    let first = run();
    let second = run();
    assert!(first.status.success(), "{:?}", first.stderr);
    assert_eq!(first.stdout, second.stdout);
    let output: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(output["schema_version"], "1.0");
    assert_eq!(output["command"], "runtime.validate");
    assert_eq!(output["scan_id"], "runtime-base");
    assert_eq!(output["data"]["profile_match"]["status"], "resolved");
    assert_eq!(
        output["data"]["profile_match"]["parent_profile_id"],
        "profile:web"
    );
    assert_eq!(output["data"]["summary"]["events"], 3);
    assert_eq!(output["data"]["summary"]["resolved_targets"], 1);
    assert_eq!(output["data"]["summary"]["external_targets"], 1);
    assert_eq!(output["data"]["summary"]["unresolved_targets"], 1);
    assert_eq!(
        output["data"]["events"][0]["source"]["node_id"],
        "file:server"
    );
    assert_eq!(
        output["data"]["events"][0]["target"]["node_id"],
        "route:users"
    );
    assert!(
        output["data"]["events"][0]["id"]
            .as_str()
            .unwrap()
            .starts_with("runtime-event:sha256:")
    );
    assert!(
        !String::from_utf8(first.stdout)
            .unwrap()
            .contains(root.path().to_str().unwrap())
    );

    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(
        store.latest_successful_id().unwrap().as_deref(),
        Some("runtime-base")
    );
}

#[test]
fn node_reference_collector_trace_passes_runtime_validate_and_import() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_runtime_trace_snapshot(&store_path, root.path());
    let trace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../workers/web/test/fixtures/runtime-collector/next.expected.json");
    fs::copy(&trace, root.path().join("runtime-collector.json")).unwrap();

    let validate = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "runtime",
            "validate",
            "--file",
            "runtime-collector.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        validate.status.success(),
        "{}",
        String::from_utf8_lossy(&validate.stderr)
    );
    let validate: serde_json::Value = serde_json::from_slice(&validate.stdout).unwrap();
    assert_eq!(validate["command"], "runtime.validate");
    assert_eq!(validate["data"]["summary"]["events"], 4);
    assert_eq!(validate["data"]["profile_match"]["status"], "resolved");

    let import = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "runtime",
            "import",
            "runtime-collector.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import: serde_json::Value = serde_json::from_slice(&import.stdout).unwrap();
    assert_eq!(import["command"], "runtime.import");
    assert_eq!(import["data"]["deduplicated"], false);
    assert!(
        import["data"]["session_id"]
            .as_str()
            .unwrap()
            .starts_with("runtime-session:sha256:")
    );
    let snapshot_id = import["data"]["snapshot_id"].as_str().unwrap();
    let snapshot = depgraph_store::Store::open(&store_path)
        .unwrap()
        .load_completed_snapshot(snapshot_id)
        .unwrap();
    assert_eq!(
        snapshot
            .edges
            .iter()
            .filter(|edge| edge.phase == "runtime")
            .count(),
        4
    );
    assert!(snapshot.evidence.iter().any(|evidence| {
        evidence
            .properties
            .get("source_session_id")
            .and_then(serde_json::Value::as_str)
            == Some("next-runtime-001")
    }));
}

#[test]
fn runtime_import_reaches_an_explicit_dedicated_store_from_another_cwd() {
    let temporary = tempfile::tempdir().unwrap();
    let repository = temporary.path().join("repository");
    let elsewhere = temporary.path().join("elsewhere");
    fs::create_dir(&repository).unwrap();
    fs::create_dir(&elsewhere).unwrap();
    let trace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../depgraph-core/tests/fixtures/runtime-trace-v1.golden.json");
    fs::copy(&trace, elsewhere.join("runtime-trace.json")).unwrap();
    let import = |store_path: &Path| {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(&elsewhere)
            .arg("--store")
            .arg(store_path)
            .args(["runtime", "import", "runtime-trace.json", "--json"])
            .assert()
    };

    let dedicated = temporary.path().join("dedicated.sqlite");
    seed_runtime_trace_snapshot(&dedicated, &repository);
    let output = import(&dedicated).code(0);
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(report["scan_id"], "runtime-base");

    // 別の root も記録した共用 Store には、cwd の外から書き込めない。
    let shared = temporary.path().join("shared.sqlite");
    seed_runtime_trace_snapshot(&shared, &repository);
    let mut store = depgraph_store::Store::open(&shared).unwrap();
    store
        .start_scan("other-root", &temporary.path().join("other"), false)
        .unwrap();
    let before = store.current_snapshot_id().unwrap();
    assert!(before.is_some());
    drop(store);
    import(&shared)
        .code(2)
        .stderr(predicate::str::contains("not found"));
    let store = depgraph_store::Store::open_read_only(&shared).unwrap();
    assert_eq!(store.current_snapshot_id().unwrap(), before);
}

#[test]
fn runtime_import_is_atomic_deduplicated_queryable_and_deterministic() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_runtime_trace_snapshot(&store_path, root.path());
    let trace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../depgraph-core/tests/fixtures/runtime-trace-v1.golden.json");
    fs::copy(&trace, root.path().join("runtime-trace.json")).unwrap();
    let base_snapshot_id = depgraph_store::Store::open(&store_path)
        .unwrap()
        .current_snapshot_id()
        .unwrap()
        .unwrap();

    let import = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "runtime",
                "import",
                "runtime-trace.json",
                "--json",
            ])
            .output()
            .unwrap()
    };
    let first = import();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first_json["command"], "runtime.import");
    assert_eq!(first_json["scan_id"], "runtime-base");
    assert_eq!(first_json["data"]["status"], "partial");
    assert_eq!(first_json["data"]["deduplicated"], false);
    let runtime_snapshot_id = first_json["data"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let runtime_session_id = first_json["data"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(runtime_snapshot_id, base_snapshot_id);

    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(
        store.current_snapshot_id().unwrap().as_deref(),
        Some(runtime_snapshot_id.as_str())
    );
    let metadata = store
        .completed_snapshot(&runtime_snapshot_id)
        .unwrap()
        .unwrap();
    assert_eq!(metadata.source_kind, "runtime");
    assert_eq!(
        metadata.runtime_session_ids.as_slice(),
        std::slice::from_ref(&runtime_session_id)
    );
    let snapshot = store.load_completed_snapshot(&runtime_snapshot_id).unwrap();
    assert!(snapshot.edges.iter().any(|edge| {
        edge.id == "edge:static" && edge.phase == "source" && edge.precision == "exact"
    }));
    assert_eq!(
        store
            .load_completed_snapshot(&base_snapshot_id)
            .unwrap()
            .edges
            .iter()
            .map(|edge| edge.id.as_str())
            .collect::<Vec<_>>(),
        ["edge:static"]
    );
    assert_eq!(
        snapshot
            .edges
            .iter()
            .filter(|edge| edge.phase == "runtime")
            .count(),
        3
    );
    assert_eq!(
        snapshot
            .nodes
            .iter()
            .filter(|node| {
                node.properties
                    .get("runtime_only")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
            })
            .count(),
        2
    );
    assert!(snapshot.profiles.iter().any(|profile| {
        profile
            .properties
            .get("profile_phase")
            .and_then(serde_json::Value::as_str)
            == Some("runtime")
    }));
    let runtime_profile_id = snapshot
        .profiles
        .iter()
        .find(|profile| {
            profile
                .properties
                .get("profile_phase")
                .and_then(serde_json::Value::as_str)
                == Some("runtime")
        })
        .unwrap()
        .id
        .clone();
    assert!(
        snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUNTIME_TARGET_UNMATCHED" })
    );
    drop(store);

    let second = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "runtime",
            "import",
            "--trace",
        ])
        .arg(fs::read_to_string(&trace).unwrap())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second_json["data"]["snapshot_id"], runtime_snapshot_id);
    assert_eq!(second_json["data"]["session_id"], runtime_session_id);
    assert_eq!(second_json["data"]["deduplicated"], true);

    let mut second_trace: serde_json::Value =
        serde_json::from_slice(&fs::read(&trace).unwrap()).unwrap();
    second_trace["session"]["id"] = json!("session-002");
    second_trace["session"]["started_at"] = json!("2026-07-23T01:00:00Z");
    second_trace["session"]["ended_at"] = json!("2026-07-23T01:00:04Z");
    second_trace["events"][0]["source"] = json!({"kind":"node","node_id":"file:server"});
    second_trace["events"][0]["target"] = json!({"kind":"node","node_id":"route:users"});
    for (index, event) in second_trace["events"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        event["timestamp"] = json!(format!("2026-07-23T01:00:0{}Z", index + 1));
    }
    let second_trace_path = root.path().join("runtime-session-002.json");
    fs::write(
        &second_trace_path,
        serde_json::to_vec_pretty(&second_trace).unwrap(),
    )
    .unwrap();
    let second_import = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "runtime",
            "import",
            "runtime-session-002.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        second_import.status.success(),
        "{}",
        String::from_utf8_lossy(&second_import.stderr)
    );
    let second_import: serde_json::Value = serde_json::from_slice(&second_import.stdout).unwrap();
    assert_eq!(second_import["data"]["deduplicated"], false);
    let two_session_snapshot_id = second_import["data"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let store = depgraph_store::Store::open(&store_path).unwrap();
    let two_session_snapshot = store
        .load_completed_snapshot(&two_session_snapshot_id)
        .unwrap();
    assert_eq!(
        store
            .runtime_sessions_for_snapshot(&two_session_snapshot_id)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        two_session_snapshot
            .edges
            .iter()
            .filter(|edge| edge.phase == "runtime")
            .count(),
        3,
        "sessions must deduplicate graph edges"
    );
    assert_eq!(
        two_session_snapshot
            .evidence
            .iter()
            .filter(|evidence| evidence.kind == "runtime")
            .count(),
        12
    );
    let calls = two_session_snapshot
        .edges
        .iter()
        .find(|edge| {
            edge.phase == "runtime" && edge.kind == "calls" && edge.source == "file:server"
        })
        .unwrap();
    let context = depgraph_store::runtime_context_for_edge(&two_session_snapshot, calls);
    assert_eq!(context.source_session_ids, ["session-001", "session-002"]);
    assert_eq!(context.observation_count, 4);
    assert_eq!(
        context.first_observed_at.as_deref(),
        Some("2026-07-23T00:00:01Z")
    );
    assert_eq!(
        context.last_observed_at.as_deref(),
        Some("2026-07-23T01:00:01Z")
    );
    drop(store);

    let deps = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "deps",
            "id:file:server",
            "--phase",
            "runtime",
            "--profile",
            runtime_profile_id.as_str(),
            "--session",
            "session-001",
            "--environment",
            "production",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        deps.status.success(),
        "{}",
        String::from_utf8_lossy(&deps.stderr)
    );
    let deps: serde_json::Value = serde_json::from_slice(&deps.stdout).unwrap();
    assert_eq!(deps["data"]["edges"].as_array().unwrap().len(), 1);
    assert!(
        deps["data"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|edge| edge["phase"] == "runtime")
    );

    let why = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "why",
            "id:file:server",
            "id:route:users",
            "--phase",
            "runtime",
            "--session",
            "session-002",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(why.status.success());
    let why: serde_json::Value = serde_json::from_slice(&why.stdout).unwrap();
    assert_eq!(why["data"]["path_found"], true);
    assert_eq!(
        why["data"]["steps"][0]["evidence"][0]["properties"]["source_session_id"],
        "session-002"
    );

    let dependents = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "dependents",
            "id:route:users",
            "--phase",
            "runtime",
            "--environment",
            "nodejs-24",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dependents.status.success());
    let dependents: serde_json::Value = serde_json::from_slice(&dependents.stdout).unwrap();
    assert_eq!(dependents["data"]["edges"].as_array().unwrap().len(), 1);

    let impact = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "impact",
            "id:route:users",
            "--phase",
            "runtime",
            "--session",
            "session-001",
            "--environment",
            "test-region-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(impact.status.success());
    let impact: serde_json::Value = serde_json::from_slice(&impact.stdout).unwrap();
    assert_eq!(impact["data"]["filters"]["phases"], json!(["runtime"]));
    assert_eq!(
        impact["data"]["filters"]["sessions"],
        json!(["session-001"])
    );

    let export = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "export",
                "--format",
                "json",
                "--phase",
                "runtime",
                "--session",
                "session-001",
            ])
            .output()
            .unwrap()
    };
    let export_first = export();
    let export_second = export();
    assert!(export_first.status.success());
    assert_eq!(export_first.stdout, export_second.stdout);
    let exported: serde_json::Value = serde_json::from_slice(&export_first.stdout).unwrap();
    assert_eq!(exported["schema_version"], "depgraph-agent-graph-export-v1");
    assert_eq!(exported["edges"].as_array().unwrap().len(), 3);
    assert!(exported.get("graph").is_none());
    assert!(exported.get("evidence").is_none());
    assert!(
        exported["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|edge| edge["phase"] == "runtime" && edge.get("properties").is_none())
    );
    for format in ["dot", "mermaid", "graphml"] {
        let render = || {
            Command::cargo_bin("depgraph")
                .unwrap()
                .args([
                    "--store",
                    store_path.to_str().unwrap(),
                    "export",
                    "--format",
                    format,
                    "--phase",
                    "runtime",
                    "--session",
                    "session-001",
                ])
                .output()
                .unwrap()
        };
        let rendered_first = render();
        let rendered_second = render();
        assert!(rendered_first.status.success());
        assert_eq!(rendered_first.stdout, rendered_second.stdout);
        let rendered = String::from_utf8(rendered_first.stdout).unwrap();
        if format == "graphml" {
            assert!(rendered.contains("<graphml xmlns="));
            assert!(rendered.contains("<data key=\"e_phase\">runtime</data>"));
            assert!(!rendered.contains("evidence_json"));
            assert!(!rendered.contains("properties_json"));
        } else {
            assert!(rendered.contains("[runtime;"));
        }
    }

    let diff = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "diff",
                base_snapshot_id.as_str(),
                two_session_snapshot_id.as_str(),
                "--phase",
                "runtime",
                "--json",
            ])
            .output()
            .unwrap()
    };
    let diff_first = diff();
    let diff_second = diff();
    assert!(
        diff_first.status.success(),
        "{}",
        String::from_utf8_lossy(&diff_first.stderr)
    );
    assert_eq!(diff_first.stdout, diff_second.stdout);
    let diff: serde_json::Value = serde_json::from_slice(&diff_first.stdout).unwrap();
    assert_eq!(diff["data"]["edges"]["added"].as_array().unwrap().len(), 3);

    let current_before_failure = depgraph_store::Store::open(&store_path)
        .unwrap()
        .current_snapshot_id()
        .unwrap();
    let malformed = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../depgraph-core/tests/fixtures/runtime-trace-v1.malformed.json");
    fs::copy(&malformed, root.path().join("runtime-malformed.json")).unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "runtime",
            "import",
            "runtime-malformed.json",
        ])
        .assert()
        .code(2);
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(store.current_snapshot_id().unwrap(), current_before_failure);
    assert_eq!(
        store
            .runtime_sessions_for_snapshot(&two_session_snapshot_id)
            .unwrap()
            .len(),
        2
    );
}

/// #467: a plain snapshot is collected in store ranges; a layered snapshot
/// (here a runtime-session child) keeps the whole-snapshot path and says so in
/// the execution diagnostics instead of silently changing overlay semantics.
#[test]
fn issue_467_health_reports_ranged_execution_for_plain_and_whole_snapshot_for_layered() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_runtime_trace_snapshot(&store_path, root.path());
    let health = || {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .args(["--store", store_path.to_str().unwrap(), "health", "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["command"], "health");
        assert!(envelope.get("partial").is_none(), "{envelope}");
        envelope["data"].clone()
    };

    let plain = health();
    assert_eq!(plain["partial_ranges"], false, "{plain}");
    assert_eq!(plain["execution"]["mode"], "ranged", "{plain}");
    assert_eq!(
        plain["execution"]["layers"],
        json!([{ "kind": "scan", "scan_id": "runtime-base" }]),
        "{plain}"
    );
    assert!(plain["execution"]["plan_digest"].is_string(), "{plain}");
    assert_eq!(
        plain["execution"]["ranges"]["total"], plain["execution"]["ranges"]["completed"],
        "{plain}"
    );
    assert!(plain["execution"]["ranges"]["total"].as_u64().unwrap() >= 1);
    assert!(
        plain["execution"]["checkpoints"]["enabled"]
            .as_bool()
            .unwrap()
    );

    let trace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../depgraph-core/tests/fixtures/runtime-trace-v1.golden.json");
    fs::copy(&trace, root.path().join("runtime-trace.json")).unwrap();
    let import = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "runtime",
            "import",
            "runtime-trace.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import: serde_json::Value = serde_json::from_slice(&import.stdout).unwrap();
    let session_id = import["data"]["session_id"].as_str().unwrap().to_owned();

    let layered = health();
    assert_eq!(layered["partial_ranges"], false, "{layered}");
    assert_eq!(layered["execution"]["mode"], "whole_snapshot", "{layered}");
    assert_eq!(
        layered["execution"]["layers"],
        json!([
            { "kind": "runtime_sessions", "session_ids": [session_id] },
            { "kind": "scan", "scan_id": "runtime-base" },
        ]),
        "{layered}"
    );
    assert!(
        layered["execution"].get("plan_digest").is_none(),
        "{layered}"
    );
    assert_eq!(layered["execution"]["ranges"]["total"], 0, "{layered}");
    assert_eq!(
        layered["execution"]["checkpoints"]["written"], 0,
        "{layered}"
    );
    assert_eq!(
        layered["execution"]["work"]["range_limit"], plain["execution"]["work"]["range_limit"],
        "{layered}"
    );
    assert_ne!(layered["snapshot_id"], plain["snapshot_id"]);
}

#[test]
fn runtime_validate_rejects_malformed_and_secret_input_with_bounded_errors() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_runtime_trace_snapshot(&store_path, root.path());
    let unopened_store_path = cache.path().join("must-not-be-opened.db");
    let fixture = |name: &str| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../depgraph-core/tests/fixtures")
            .join(name)
    };
    for name in [
        "runtime-trace-v1.malformed.json",
        "runtime-trace-v1.secret.json",
        "runtime-trace-v1.golden.json",
    ] {
        fs::copy(fixture(name), root.path().join(name)).unwrap();
    }

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            unopened_store_path.to_str().unwrap(),
            "runtime",
            "validate",
            "--file",
            "runtime-trace-v1.malformed.json",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("repository-relative path"))
        .stderr(predicate::str::contains("../outside.ts").not());
    assert!(!unopened_store_path.exists());

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            unopened_store_path.to_str().unwrap(),
            "runtime",
            "validate",
            "--file",
            "runtime-trace-v1.secret.json",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("secret"))
        .stderr(predicate::str::contains("fixture-secret-value").not());
    assert!(!unopened_store_path.exists());

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            unopened_store_path.to_str().unwrap(),
            "runtime",
            "validate",
            "--file",
            "runtime-trace-v1.golden.json",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("read-only"));
    assert!(!unopened_store_path.exists());
}

#[test]
fn snapshot_create_list_and_show_are_canonical_and_scriptable() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_safe_rust_scan(&store_path, root.path(), "Cargo.toml");
    let service = DepgraphService::new(
        DepgraphServiceConfig::new(
            root.path(),
            &store_path,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )
        .unwrap(),
    );

    let created = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "snapshot",
            "create",
            "baseline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(created.status.success(), "{:?}", created.stderr);
    let created: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    assert_eq!(created["schema_version"], "1.0");
    assert_eq!(created["command"], "snapshot.create");
    assert_eq!(created["data"]["name"], "baseline");
    assert_eq!(created["data"]["snapshot"]["status"], "completed");
    let snapshot_id = created["data"]["snapshot"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(snapshot_id.starts_with("snapshot:sha256:"));

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "snapshot",
            "create",
            "alpha",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("created snapshot name: alpha"));

    let list = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "snapshot",
                "list",
                "--json",
            ])
            .output()
            .unwrap()
    };
    let first_list = list();
    let second_list = list();
    assert!(first_list.status.success(), "{:?}", first_list.stderr);
    assert_eq!(first_list.stdout, second_list.stdout);
    let listed: serde_json::Value = serde_json::from_slice(&first_list.stdout).unwrap();
    assert_eq!(listed["command"], "snapshot.list");
    assert_eq!(listed["data"][0]["name"], "alpha");
    assert_eq!(listed["data"][1]["name"], "baseline");
    assert_eq!(listed["data"][0]["id"], snapshot_id);
    assert_eq!(listed["data"][0]["status"], "completed");
    assert_eq!(
        listed["data"][0]["source_revision"],
        serde_json::Value::Null
    );
    assert_eq!(listed["data"][0]["profile_ids"], json!(["rust:safe"]));
    assert_eq!(
        listed["data"][0]["coverage"]["completeness"],
        json!(["syntax-complete"])
    );
    assert_eq!(
        listed["data"],
        serde_json::to_value(service.list_completed_snapshots().unwrap()).unwrap(),
        "CLI snapshot list must be the service value inside its frontend envelope"
    );

    let show = |selector: &str| {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "snapshot",
                "show",
                selector,
                "--json",
            ])
            .output()
            .unwrap()
    };
    let by_name = show("BASELINE");
    let by_id = show(&snapshot_id);
    assert!(by_name.status.success(), "{:?}", by_name.stderr);
    assert!(by_id.status.success(), "{:?}", by_id.stderr);
    let by_name: serde_json::Value = serde_json::from_slice(&by_name.stdout).unwrap();
    let by_id: serde_json::Value = serde_json::from_slice(&by_id.stdout).unwrap();
    assert_eq!(by_name["data"], by_id["data"]);
    assert_eq!(by_name["data"]["names"], json!(["alpha", "baseline"]));
    assert_eq!(by_name["data"]["scan_id"], "safe-rust-scan");
    assert_eq!(
        by_name["data"],
        serde_json::to_value(
            service
                .show_completed_snapshot(&SnapshotLocator::parse("BASELINE").unwrap())
                .unwrap()
        )
        .unwrap(),
        "CLI snapshot show must be the service value inside its frontend envelope"
    );

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "snapshot",
            "show",
            "current",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("snapshot: {snapshot_id}")))
        .stdout(predicate::str::contains("names: alpha,baseline"))
        .stdout(predicate::str::contains("status: completed"))
        .stdout(predicate::str::contains("revision: unknown"))
        .stdout(predicate::str::contains("profiles: rust:safe"))
        .stdout(predicate::str::contains("coverage:"));
}

#[test]
fn snapshot_commands_reject_duplicates_reserved_names_missing_snapshots_and_failed_attempts() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_safe_rust_scan(&store_path, root.path(), "Cargo.toml");

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "snapshot",
            "create",
            "baseline",
        ])
        .assert()
        .success();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "snapshot",
            "create",
            "BASELINE",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("already exists"));
    for invalid in ["current", "latest", "snapshot:short", "contains space"] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "snapshot",
                "create",
                invalid,
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("snapshot name"));
    }
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "snapshot",
            "show",
            "missing",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("was not found"));

    {
        let mut store = depgraph_store::Store::open(&store_path).unwrap();
        store
            .start_scan("failed-attempt", root.path(), false)
            .unwrap();
        store
            .finish_scan("failed-attempt", "failed", Some("worker failed"), false)
            .unwrap();
    }
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "--scan-id",
            "failed-attempt",
            "snapshot",
            "create",
            "failed-name",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("has no completed snapshot"));

    let empty_store = cache.path().join("empty.db");
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            empty_store.to_str().unwrap(),
            "snapshot",
            "create",
            "first",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "no current completed snapshot is available",
        ));
}

#[test]
fn diff_is_canonical_filterable_and_exposes_human_evidence() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let baseline_id =
        seed_cli_diff_snapshot(&store_path, root.path(), "diff-baseline", "baseline", false);
    let target_id = seed_cli_diff_snapshot(&store_path, root.path(), "diff-target", "target", true);

    let run_json = |extra: &[&str]| {
        let mut arguments = vec![
            "--store",
            store_path.to_str().unwrap(),
            "diff",
            "BASELINE",
            target_id.as_str(),
            "--json",
        ];
        arguments.extend_from_slice(extra);
        Command::cargo_bin("depgraph")
            .unwrap()
            .args(arguments)
            .output()
            .unwrap()
    };
    let first = run_json(&[]);
    let second = run_json(&[]);
    assert!(first.status.success(), "{:?}", first.stderr);
    assert_eq!(first.stdout, second.stdout);
    let output: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(output["schema_version"], "1.0");
    assert_eq!(output["command"], "diff");
    assert_eq!(output["data"]["from_snapshot_id"], baseline_id);
    assert_eq!(output["data"]["to_snapshot_id"], target_id);
    assert_eq!(output["data"]["filters"]["kind"], json!([]));
    assert_eq!(
        output["data"]["summary"]["nodes"],
        json!({
            "added": 1,
            "removed": 1,
            "changed": 1
        })
    );
    assert_eq!(output["data"]["summary"]["renames"]["confirmed"], 1);
    assert_eq!(output["data"]["renames"][0]["old_id"], "file:old");
    assert_eq!(output["data"]["renames"][0]["new_id"], "file:new");
    assert_eq!(output["data"]["sites"]["added"][0]["id"], "site:new");
    assert_eq!(output["data"]["edges"]["added"][0]["id"], "edge:new");
    assert_eq!(
        output["data"]["evidence"]["added"][0]["owner_id"],
        "edge:new"
    );

    let symbol = run_json(&["--kind", "symbol"]);
    assert!(symbol.status.success(), "{:?}", symbol.stderr);
    let symbol: serde_json::Value = serde_json::from_slice(&symbol.stdout).unwrap();
    assert_eq!(symbol["data"]["nodes"]["added"][0]["id"], "symbol:added");
    assert_eq!(
        symbol["data"]["nodes"]["removed"][0]["id"],
        "symbol:removed"
    );
    assert_eq!(symbol["data"]["sites"]["added"], json!([]));
    assert!(symbol["data"].get("coverage").is_none());

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "diff",
            "baseline",
            "target",
            "--kind",
            "symbol",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("coverage: excluded by filters"));

    let profile = run_json(&["--profile", "fixture:safe"]);
    assert!(profile.status.success(), "{:?}", profile.stderr);
    let profile: serde_json::Value = serde_json::from_slice(&profile.stdout).unwrap();
    assert_eq!(
        profile["data"]["profiles"]["changed"][0]["id"],
        "fixture:safe"
    );
    assert_eq!(profile["data"]["sites"]["added"][0]["id"], "site:new");
    assert_eq!(profile["data"]["nodes"]["added"], json!([]));

    let phase = run_json(&["--phase", "semantic"]);
    assert!(phase.status.success(), "{:?}", phase.stderr);
    let phase: serde_json::Value = serde_json::from_slice(&phase.stdout).unwrap();
    assert_eq!(phase["data"]["edges"]["added"][0]["id"], "edge:new");
    assert_eq!(phase["data"]["sites"]["added"], json!([]));

    let status = run_json(&["--status", "unresolved"]);
    assert!(status.status.success(), "{:?}", status.stderr);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["data"]["sites"]["added"][0]["id"], "site:new");
    assert_eq!(status["data"]["edges"]["added"][0]["id"], "edge:new");
    assert_eq!(
        status["data"]["evidence"]["added"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "diff",
            "baseline",
            "target",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("total changes:"))
        .stdout(predicate::str::contains(
            "R [file; exact] file:old -> file:new",
        ))
        .stdout(predicate::str::contains(
            "evidence: edge:edge:new#0 [semantic fixture@1.0] src/new.go:7:1-7:8",
        ));
}

#[test]
fn diff_empty_and_selector_errors_have_stable_exit_codes() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let snapshot_id =
        seed_cli_diff_snapshot(&store_path, root.path(), "diff-empty", "baseline", false);
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "diff",
            "baseline",
            snapshot_id.as_str(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let output: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output["data"]["summary"]["empty"], true);
    assert_eq!(output["data"]["summary"]["total_changes"], 0);
    assert_eq!(output["data"]["from_snapshot_id"], snapshot_id);
    assert_eq!(output["data"]["to_snapshot_id"], snapshot_id);

    {
        let mut store = depgraph_store::Store::open(&store_path).unwrap();
        store
            .start_scan("failed-diff-attempt", root.path(), false)
            .unwrap();
        store
            .finish_scan(
                "failed-diff-attempt",
                "failed",
                Some("worker failed"),
                false,
            )
            .unwrap();
    }
    for selector in ["missing", "failed-diff-attempt"] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "diff",
                selector,
                "baseline",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("snapshot selector"));
    }
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "diff",
            "baseline",
            "baseline",
            "--kind",
            "",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "diff kind filter must not be empty",
        ));
}

#[test]
fn policy_command_reports_public_api_impact_and_safe_github_annotation() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/consumer.go"),
        "package fixture\n\nfunc Consumer() {}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/public.go"),
        "package fixture\n\n// PublicAPI\n\nfunc PublicAPI() string { return \"safe\" }\n",
    )
    .unwrap();
    let baseline_id = seed_policy_snapshot(
        &store_path,
        root.path(),
        "policy-baseline",
        "policy-baseline",
        false,
    );
    let target_id = seed_policy_snapshot(
        &store_path,
        root.path(),
        "policy-target",
        "policy-target",
        true,
    );
    fs::write(
        root.path().join(".depgraph.toml"),
        r#"
schema_version = 1

[policy]
schema_version = "1.0"

[[policy.rules]]
id = "stable-public-api"
kind = "public_api_change"
severity = "error"
source = { kind = "symbol", field = "id", match = "exact", value = "symbol:consumer", cardinality = "one", exclude = [], scope = { paths = [], packages = [] } }
target = { kind = "symbol", field = "id", match = "exact", value = "symbol:public-api", cardinality = "one", exclude = [], scope = { paths = [], packages = [] } }
profiles = { include = [{ match = "exact", value = "fixture:safe" }], exclude = [] }
condition = { op = "all", conditions = [] }
precisions = ["exact"]
resolution_statuses = ["resolved"]
evidence = { kinds = ["source"], minimum_spans = 1, primary_only = true }
"#,
    )
    .unwrap();

    let run = |mode: &str| {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "policy",
                "policy-baseline",
                "policy-target",
                mode,
            ])
            .output()
            .unwrap()
    };
    let json_output = run("--json");
    let repeated_json_output = run("--json");
    assert_eq!(
        json_output.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&json_output.stdout),
        String::from_utf8_lossy(&json_output.stderr)
    );
    assert_eq!(json_output.stdout, repeated_json_output.stdout);
    assert_eq!(json_output.stderr, repeated_json_output.stderr);
    let report: serde_json::Value = serde_json::from_slice(&json_output.stdout).unwrap();
    assert_eq!(report["command"], "policy");
    assert_eq!(report["data"]["from_snapshot_id"], baseline_id);
    assert_eq!(report["data"]["to_snapshot_id"], target_id);
    assert_eq!(
        report["data"]["result"]["api_changes"][0]["kind"],
        "removed"
    );
    assert_eq!(
        report["data"]["result"]["violations"][0]["dependency_path"][0]["edge_id"],
        "edge:consumer-public-api"
    );
    assert_eq!(
        report["data"]["result"]["violations"][0]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|span| span["path"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["src/consumer.go", "src/public.go"]
    );
    assert_eq!(report["data"]["result"]["exit_code"], 1);

    let annotations = run("--github-annotations");
    assert_eq!(annotations.status.code(), Some(1));
    let annotations = String::from_utf8(annotations.stdout).unwrap();
    assert!(annotations.starts_with(
        "::error file=src/consumer.go,line=3,col=1,endLine=3,endColumn=20,title=depgraph policy stable-public-api::"
    ));
    assert!(!annotations.contains(&root.path().to_string_lossy().to_string()));
    assert!(!annotations.contains("super-secret-value"));

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "policy",
            "policy-baseline",
            "policy-target",
            "--json",
            "--github-annotations",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "cannot be used with '--github-annotations'",
        ));
}

#[test]
fn large_diff_json_is_complete_sorted_and_repeatable() {
    const NODE_COUNT: usize = 2_048;
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let mut store = depgraph_store::Store::open(&store_path).unwrap();
    let from_id =
        seed_large_cli_diff_snapshot(&mut store, root.path(), "large-from", 1, NODE_COUNT);
    let to_id = seed_large_cli_diff_snapshot(&mut store, root.path(), "large-to", 2, NODE_COUNT);
    drop(store);
    let run = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "diff",
                from_id.as_str(),
                to_id.as_str(),
                "--json",
            ])
            .output()
            .unwrap()
    };
    let first = run();
    let second = run();
    assert!(first.status.success(), "{:?}", first.stderr);
    assert_eq!(first.stdout, second.stdout);
    let output: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let changed = output["data"]["nodes"]["changed"].as_array().unwrap();
    assert_eq!(changed.len(), NODE_COUNT);
    assert_eq!(changed.first().unwrap()["id"], "file:00000");
    assert_eq!(changed.last().unwrap()["id"], "file:02047");
    assert_eq!(output["data"]["summary"]["nodes"]["changed"], NODE_COUNT);
}

#[test]
fn impact_changed_set_is_read_only_deterministic_and_maps_renames() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let git_trace_path = cache.path().join("git-trace.log");
    run_git(root.path(), &["init", "--quiet"]);
    run_git(
        root.path(),
        &["config", "user.email", "test@example.invalid"],
    );
    run_git(root.path(), &["config", "user.name", "Test"]);
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/old.go"), "package fixture\n").unwrap();
    run_git(root.path(), &["add", "src/old.go"]);
    run_git(root.path(), &["commit", "--quiet", "-m", "base"]);
    let base = run_git(root.path(), &["rev-parse", "HEAD"]);
    run_git(root.path(), &["mv", "src/old.go", "src/new.go"]);
    run_git(root.path(), &["commit", "--quiet", "-m", "rename"]);
    fs::write(
        root.path().join("src/new.go"),
        "package fixture\n// dirty\n",
    )
    .unwrap();
    fs::write(root.path().join("src/untracked.go"), "package fixture\n").unwrap();
    let status_before = run_git(root.path(), &["status", "--porcelain=v1"]);

    seed_cli_diff_snapshot(
        &store_path,
        root.path(),
        "impact-baseline",
        "impact-baseline",
        false,
    );
    seed_cli_diff_snapshot(
        &store_path,
        root.path(),
        "impact-target",
        "impact-target",
        true,
    );

    let run_json = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .env("GIT_TRACE", &git_trace_path)
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "impact",
                "path:src/new.go",
                "--changed",
                base.as_str(),
                "--json",
            ])
            .output()
            .unwrap()
    };
    let first = run_json();
    let second = run_json();
    assert!(first.status.success(), "{:?}", first.stderr);
    assert_eq!(first.stdout, second.stdout);
    let output: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(output["schema_version"], "1.0");
    assert_eq!(output["command"], "impact");
    assert_eq!(output["scan_id"], "impact-target");
    assert_eq!(output["data"]["root"]["id"], "file:new");
    assert_eq!(output["data"]["root_impacted"], true);
    assert_eq!(output["data"]["complete"], true);
    assert!(
        output["data"]["changed_set"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| {
                change["status"] == "renamed"
                    && change["old_path"] == "src/old.go"
                    && change["new_path"] == "src/new.go"
            })
    );
    assert!(
        output["data"]["mappings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mapping| {
                mapping["change"]["status"] == "renamed"
                    && mapping["new_node_ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|id| id == "file:new")
            })
    );
    assert_eq!(
        run_git(root.path(), &["status", "--porcelain=v1"]),
        status_before
    );
    assert!(!root.path().join(".git/index.lock").exists());
    assert!(!git_trace_path.exists());

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "impact",
            "path:src/new.go",
            "--changed",
            base.as_str(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("renamed src/old.go -> src/new.go"))
        .stdout(predicate::str::contains(
            "result: impacted=true complete=true",
        ));
}

fn seed_impact_graph_snapshot(
    store_path: &Path,
    root: &Path,
    nodes: &[(&str, Option<&str>)],
    edges: &[(&str, &str)],
) {
    let scan_id = "changed-set-impact";
    let head = run_git(root, &["rev-parse", "HEAD"]);
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision(scan_id, root, false, Some(&head))
        .unwrap();
    let coverage = json!({
        "profiles": 1, "files_discovered": 0, "files_analyzed": 0, "files_skipped": 0,
        "dependency_sites": 0, "resolved": 0, "candidates": 0, "external": 0,
        "unresolved": 0, "unsupported_syntax": 0, "project_code_executed": false,
        "completeness": ["syntax-complete"], "reasons": []
    });
    let mut seq = 0_u64;
    let mut event = |name: &str| {
        seq += 1;
        json!({
            "event": name, "protocol_version": "1.0", "scan_id": scan_id,
            "adapter": "fixture", "adapter_version": "1.0", "seq": seq
        })
    };
    let mut events = Vec::new();
    let mut started = event("scan_started");
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    events.push(started);
    let mut profile = event("profile_declared");
    profile["profile"] = json!({
        "id": "fixture:impact", "language": "fixture", "features": [],
        "environment": {}, "properties": {}
    });
    events.push(profile);
    for (id, path) in nodes {
        let mut node = event("node_upsert");
        node["node"] = json!({
            "id": id, "kind": "file", "locator": format!("file:{id}"), "display_name": id,
            "properties": path.map_or_else(|| json!({}), |path| json!({"path": path}))
        });
        events.push(node);
    }
    for (source, target) in edges {
        let mut edge = event("edge_upsert");
        edge["edge"] = json!({
            "id": format!("edge:{source}->{target}"), "source": source, "target": target,
            "kind": "imports", "phase": "source", "environment": "host",
            "profile_id": "fixture:impact", "resolution_status": "resolved",
            "precision": "exact", "condition": {"op": "all", "conditions": []},
            "generated": false
        });
        events.push(edge);
    }
    let mut profile_completed = event("profile_completed");
    profile_completed["profile_id"] = json!("fixture:impact");
    profile_completed["coverage"] = coverage.clone();
    events.push(profile_completed);
    let mut completed = event("scan_completed");
    completed["coverage"] = coverage;
    events.push(completed);
    for event in &events {
        store.ingest_event(event).unwrap();
    }
    store.finish_scan(scan_id, "completed", None, true).unwrap();
}

/// Two changed files with disjoint dependents, a deleted file absent from the
/// snapshot, and an untracked file.
fn changed_set_impact_cli_fixture() -> (tempfile::TempDir, tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    run_git(root.path(), &["init", "--quiet"]);
    run_git(
        root.path(),
        &["config", "user.email", "test@example.invalid"],
    );
    run_git(root.path(), &["config", "user.name", "Test"]);
    fs::create_dir(root.path().join("src")).unwrap();
    for file in ["src/a.rs", "src/b.rs", "src/c.rs", "src/gone.rs"] {
        fs::write(root.path().join(file), format!("// {file}\n")).unwrap();
        run_git(root.path(), &["add", file]);
    }
    run_git(root.path(), &["commit", "--quiet", "-m", "base"]);
    seed_impact_graph_snapshot(
        &store_path,
        root.path(),
        &[
            ("a", Some("src/a.rs")),
            ("b", Some("src/b.rs")),
            ("c", Some("src/c.rs")),
            ("p", None),
            ("w", None),
            ("x", None),
            ("y", None),
            ("z", None),
        ],
        &[
            ("x", "a"),
            ("z", "x"),
            ("y", "b"),
            ("w", "y"),
            ("w", "x"),
            ("p", "c"),
        ],
    );
    fs::write(root.path().join("src/a.rs"), "// a changed\n").unwrap();
    fs::write(root.path().join("src/b.rs"), "// b changed\n").unwrap();
    fs::remove_file(root.path().join("src/gone.rs")).unwrap();
    fs::write(root.path().join("src/untracked.rs"), "// new\n").unwrap();
    (root, cache, store_path)
}

fn impact_json(root: &Path, store_path: &Path, arguments: &[&str]) -> serde_json::Value {
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root)
        .args(["--store", store_path.to_str().unwrap(), "impact"])
        .args(arguments)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "impact {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn impacted_ids_beyond_depth_zero(
    output: &serde_json::Value,
) -> std::collections::BTreeSet<String> {
    output["data"]["impacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["depth"].as_u64().unwrap() > 0)
        .map(|item| item["node"]["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn impact_changed_without_selector_unions_every_changed_file() {
    let (root, _cache, store_path) = changed_set_impact_cli_fixture();

    let whole = impact_json(root.path(), &store_path, &["--changed", "HEAD"]);
    assert_eq!(whole["command"], "impact");
    assert_eq!(whole["scan_id"], "changed-set-impact");
    assert_eq!(whole["data"]["mode"], "changed_set");
    assert_eq!(whole["data"]["complete"], true);

    let mut expected = std::collections::BTreeSet::new();
    for file in ["src/a.rs", "src/b.rs"] {
        let single = impact_json(root.path(), &store_path, &[&format!("path:{file}")]);
        expected.extend(impacted_ids_beyond_depth_zero(&single));
    }
    assert_eq!(impacted_ids_beyond_depth_zero(&whole), expected);
    assert_eq!(
        expected,
        ["w", "x", "y", "z"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    let impacts = whole["data"]["impacts"].as_array().unwrap();
    let w = impacts
        .iter()
        .find(|item| item["node"]["id"] == "w")
        .unwrap();
    assert_eq!(w["depth"], 2);
    assert_eq!(w["changed_paths"], json!(["src/a.rs", "src/b.rs"]));
    assert_eq!(w["dependency_path"].as_array().unwrap().len(), 2);
    assert_eq!(
        whole["data"]["unmapped"],
        json!([
            {"status": "deleted", "old_path": "src/gone.rs", "reason": "deleted"},
            {"status": "untracked", "new_path": "src/untracked.rs", "reason": "not_in_snapshot"}
        ])
    );

    let again = impact_json(root.path(), &store_path, &["--changed", "HEAD"]);
    assert_eq!(whole, again);
}

#[test]
fn impact_changed_without_selector_prints_a_summary() {
    let (root, _cache, store_path) = changed_set_impact_cli_fixture();
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "impact",
            "--changed",
            "HEAD",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("impact changed set: ref=HEAD "))
        .stdout(predicate::str::contains(
            "paths=4 mapped_paths=2 unmapped=2 changed_nodes=2",
        ))
        .stdout(predicate::str::contains(
            "result: complete=true impacts=6 depth=unbounded",
        ))
        .stdout(predicate::str::contains("  0 file file:a id:a from=src/a.rs\n"))
        .stdout(predicate::str::contains(
            "  2 file file:w id:w from=src/a.rs,src/b.rs\n",
        ))
        .stdout(predicate::str::contains(
            "unmapped:\n  deleted src/gone.rs (deleted)\n  untracked src/untracked.rs (not_in_snapshot)\n",
        ));
}

#[test]
fn impact_requires_a_selector_or_changed_ref() {
    let (root, _cache, store_path) = changed_set_impact_cli_fixture();
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store_path.to_str().unwrap(), "impact", "--json"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "impact requires a SELECTOR unless --changed <GIT_REF> is given",
        ));
}

#[test]
fn impact_changed_since_error_never_discloses_raw_git_stderr() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    run_git(root.path(), &["init", "--quiet"]);
    run_git(
        root.path(),
        &["config", "user.email", "test@example.invalid"],
    );
    run_git(root.path(), &["config", "user.name", "Test"]);
    run_git(
        root.path(),
        &["commit", "--quiet", "--allow-empty", "-m", "head"],
    );
    seed_cli_diff_snapshot(
        &store_path,
        root.path(),
        "impact-git-stderr",
        "impact-git-stderr",
        true,
    );

    // Inject a hostile absolute path into raw Git stderr via object alternates.
    // Missing-gitdir failures on Git 2.54+ report "(null)" and no longer echo the
    // path, so alternates keep the redaction precondition portable across versions.
    const SECRET_MARKER: &str = "Bearer-review-secret";
    let private_alternate = cache
        .path()
        .join(format!("private-absolute-{SECRET_MARKER}"))
        .join("objects");
    assert!(private_alternate.is_absolute());
    let alternates = root.path().join(".git/objects/info/alternates");
    fs::create_dir_all(alternates.parent().unwrap()).unwrap();
    fs::write(&alternates, format!("{}\n", private_alternate.display())).unwrap();
    let leaky = std::process::Command::new("git")
        .arg("-C")
        .arg(root.path())
        .args(["cat-file", "-p", "HEAD"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    let leaky_stderr = String::from_utf8_lossy(&leaky.stderr);
    assert!(
        leaky_stderr.contains(SECRET_MARKER),
        "precondition: raw Git stderr must mention the hostile alternate path; got {leaky_stderr:?}"
    );
    assert!(
        leaky_stderr.contains(private_alternate.to_string_lossy().as_ref()),
        "precondition: raw Git stderr must mention the absolute alternate path; got {leaky_stderr:?}"
    );

    // Break the repository so impact's read-only Git query fails closed.
    let private_git = cache
        .path()
        .join(format!("private-absolute-{SECRET_MARKER}.git"));
    fs::rename(root.path().join(".git"), &private_git).unwrap();
    fs::write(
        root.path().join(".git"),
        format!("gitdir: {}\n", private_git.display()),
    )
    .unwrap();
    assert!(!run_git(root.path(), &["rev-parse", "HEAD"]).is_empty());
    fs::rename(&private_git, cache.path().join("relocated.git")).unwrap();

    let raw_failure = std::process::Command::new("git")
        .arg("-C")
        .arg(root.path())
        .args(["rev-parse", "--show-prefix"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        !raw_failure.status.success(),
        "relocated gitdir must make Git fail; stderr={:?} stdout={:?}",
        String::from_utf8_lossy(&raw_failure.stderr),
        String::from_utf8_lossy(&raw_failure.stdout)
    );

    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "impact",
            "path:src/new.go",
            "--changed",
            "HEAD",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let public_error = String::from_utf8(output.stderr).unwrap();
    assert!(public_error.contains("read-only Git query failed"));
    let private_alternate = private_alternate.to_string_lossy();
    let private_git = private_git.to_string_lossy();
    let raw_failure_stderr = String::from_utf8_lossy(&raw_failure.stderr);
    for forbidden in [
        leaky_stderr.trim(),
        raw_failure_stderr.trim(),
        SECRET_MARKER,
        private_alternate.as_ref(),
        private_git.as_ref(),
    ] {
        if forbidden.is_empty() {
            continue;
        }
        assert!(
            !public_error.contains(forbidden),
            "CLI error disclosed hostile Git stderr fragment {forbidden:?}: {public_error}"
        );
    }
}

#[test]
fn impact_queries_recompute_canonically_without_reading_or_writing_the_cache() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    seed_cli_diff_snapshot(
        &store_path,
        root.path(),
        "impact-cache-target",
        "impact-cache-target",
        true,
    );

    let run = |extra: &[&str]| {
        let mut arguments = vec![
            "--store",
            store_path.to_str().unwrap(),
            "--scan-id",
            "impact-cache-target",
            "impact",
            "path:src/new.go",
        ];
        arguments.extend_from_slice(extra);
        Command::cargo_bin("depgraph")
            .unwrap()
            .args(arguments)
            .output()
            .unwrap()
    };
    let first = run(&["--json"]);
    let second = run(&["--json"]);
    assert!(first.status.success(), "{:?}", first.stderr);
    assert!(second.status.success(), "{:?}", second.stderr);
    assert_eq!(first.stdout, second.stdout);
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(store.impact_query_cache_entry_count().unwrap(), 0);
    drop(store);

    let filtered = run(&["--depth", "1", "--json"]);
    assert!(filtered.status.success(), "{:?}", filtered.stderr);
    let filtered: serde_json::Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(filtered["data"]["filters"]["depth"], 1);
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(store.impact_query_cache_entry_count().unwrap(), 0);
}

#[test]
fn scan_plan_discovers_nested_units_without_starting_workers_or_writing_a_store() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("backend")).unwrap();
    fs::create_dir_all(root.path().join("frontend/packages/ui")).unwrap();
    fs::write(
        root.path().join("backend/go.mod"),
        "module example.test/backend\n\ngo 1.23\n",
    )
    .unwrap();
    fs::write(
        root.path().join("backend/main.go"),
        "package main\nfunc main() {}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("frontend/package.json"),
        r#"{"private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    fs::write(
        root.path().join("frontend/packages/ui/package.json"),
        r#"{"name":"@fixture/ui"}"#,
    )
    .unwrap();
    fs::write(
        root.path().join("frontend/packages/ui/index.ts"),
        "export const version = 1;\n",
    )
    .unwrap();
    let store = cache.path().join("graph.sqlite");
    let run = || {
        Command::cargo_bin("depgraph")
            .unwrap()
            .env(
                "DEPGRAPH_GO_WORKER",
                cache.path().join("worker-must-not-run"),
            )
            .env(
                "DEPGRAPH_WEB_WORKER",
                cache.path().join("worker-must-not-run"),
            )
            .args([
                "--store",
                store.to_str().unwrap(),
                "scan",
                root.path().to_str().unwrap(),
                "--plan",
                "--json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    };
    let first = run();
    let second = run();
    assert_eq!(first, second);
    let plan: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(plan["contract_version"], "depgraph-analysis-plan-v1");
    let units = plan["units"].as_array().unwrap();
    assert!(
        units
            .iter()
            .any(|unit| unit["unit_root"] == "backend" && unit["adapter"] == "go")
    );
    assert!(
        units
            .iter()
            .any(|unit| unit["unit_root"] == "frontend/packages/ui" && unit["adapter"] == "web")
    );
    assert!(!store.exists());
    assert_eq!(fs::read_dir(cache.path()).unwrap().count(), 0);
}

#[test]
fn scan_split_plan_explains_execution_units_without_starting_workers_or_writing_a_store() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("backend")).unwrap();
    fs::create_dir_all(root.path().join("frontend/packages/ui")).unwrap();
    fs::write(
        root.path().join("backend/go.mod"),
        "module example.test/backend\n\ngo 1.23\n",
    )
    .unwrap();
    for index in 0..3 {
        fs::write(
            root.path().join(format!("backend/file{index}.go")),
            format!("package backend\nconst Value{index} = {index}\n"),
        )
        .unwrap();
    }
    fs::write(
        root.path().join("frontend/package.json"),
        r#"{"private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    fs::write(
        root.path().join("frontend/packages/ui/package.json"),
        r#"{"name":"@fixture/ui"}"#,
    )
    .unwrap();
    fs::write(
        root.path().join("frontend/packages/ui/index.ts"),
        "export const version = 1;\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".depgraph.toml"),
        "schema_version = 1\n[scan]\nmax_unit_source_files = 2\n",
    )
    .unwrap();
    let store = cache.path().join("graph.sqlite");
    let run = |json: bool| {
        let mut args = vec![
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--split-plan",
        ];
        if json {
            args.push("--json");
        }
        Command::cargo_bin("depgraph")
            .unwrap()
            .env(
                "DEPGRAPH_GO_WORKER",
                cache.path().join("worker-must-not-run"),
            )
            .env(
                "DEPGRAPH_WEB_WORKER",
                cache.path().join("worker-must-not-run"),
            )
            .args(args)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    };
    let first = run(true);
    let second = run(true);
    assert_eq!(first, second, "the split plan is deterministic");
    let split: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(split["contract_version"], "depgraph-analysis-split-plan-v1");
    let units = split["execution_units"].as_array().unwrap();
    let backend_syntax = units
        .iter()
        .filter(|unit| unit["ownership"]["unit_root"] == "backend" && unit["stage"] == "syntax")
        .collect::<Vec<_>>();
    assert_eq!(
        backend_syntax.len(),
        2,
        "three Go files with a two-file budget split the syntax stage into two input batches"
    );
    assert!(backend_syntax.iter().all(|unit| {
        unit["split_kind"] == "input_batch"
            && unit["loader"]["input_split"] == true
            && unit["split_reasons"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("source_file_budget"))
    }));
    let backend_semantic = units
        .iter()
        .filter(|unit| unit["ownership"]["unit_root"] == "backend" && unit["stage"] == "semantic")
        .collect::<Vec<_>>();
    assert_eq!(backend_semantic.len(), 1);
    assert_eq!(backend_semantic[0]["loader"]["kind"], "module");
    assert_eq!(backend_semantic[0]["loader"]["input_split"], false);
    assert!(units.iter().any(
        |unit| unit["ownership"]["unit_root"] == "frontend/packages/ui" && unit["adapter"] == "web"
    ));
    assert!(split["parallelism"]["waves"].as_array().unwrap().len() >= 2);
    for unit in units {
        for path in unit["loader"]["paths"].as_array().unwrap() {
            assert!(
                !path.as_str().unwrap().starts_with('/'),
                "loader paths stay repository-relative"
            );
        }
    }

    let text = String::from_utf8(run(false)).unwrap();
    assert!(text.starts_with("analysis split plan: "));
    assert!(text.contains("budget: 2 concurrent units, 2 files"));
    assert!(text.contains("go backend syntax [1/2] input_batch: owns 2 files"));
    assert!(text.contains("go backend semantic [1/1] whole:"));
    assert!(text.contains("loader module reads 3 files"));
    assert!(text.contains("reasons source_file_budget"));
    assert!(text.contains("limitation: estimates_are_heuristic"));
    assert!(!store.exists());
    assert_eq!(fs::read_dir(cache.path()).unwrap().count(), 0);
}

#[test]
fn empty_safe_scan_uses_external_store_and_reports_json() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.db");
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"completed\""))
        .stdout(predicate::str::contains("\"project_code_executed\": false"));
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"layer\": \"semantic\""))
        .stdout(predicate::str::contains("\"outcome\": \"hit\""))
        .stdout(predicate::str::contains("\"reason\": \"validated\""));
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--no-cache",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"outcome\": \"reject\""))
        .stdout(predicate::str::contains(
            "\"reason\": \"disabled-by-request\"",
        ));
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store.to_str().unwrap(), "doctor", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "\"store_schema_version\": {}",
            depgraph_store::STORE_SCHEMA_VERSION
        )))
        .stdout(predicate::str::contains("\"cache_contract_version\": 2"))
        .stdout(predicate::str::contains(
            "\"impact_query_cache_contract_version\": 1",
        ))
        .stdout(predicate::str::contains("\"semantic\": 1"));
    assert!(store.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn writer_commands_respect_the_store_writer_lock() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.db");
    let _store_writer_lock = depgraph_core::acquire_store_writer_lock(&store).unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "another store writer is already running for store",
        ));

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store.to_str().unwrap(),
            "snapshot",
            "create",
            "locked",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "another store writer is already running for store",
        ));

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "another store writer is already running for store",
        ));
}

#[test]
fn build_mode_refuses_implicit_or_missing_consent_without_executing_project_code() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let marker = root.path().join("PROJECT_BUILD_EXECUTED");
    let package_json = format!(
        r#"{{"scripts":{{"build":"node -e \"require('fs').writeFileSync('{}','unsafe')\""}}}}"#,
        marker.display()
    );
    serde_json::from_str::<serde_json::Value>(&package_json).unwrap();
    fs::write(root.path().join("package.json"), package_json).unwrap();

    for ci in ["false", "true"] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .env("CI", ci)
            .env("DEPGRAPH_ALLOW_PROJECT_CODE", "1")
            .args([
                "--store",
                cache.path().join(format!("{ci}.db")).to_str().unwrap(),
                "resolve",
                "--build",
                root.path().to_str().unwrap(),
            ])
            .assert()
            .code(4)
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("permission denied"))
            .stderr(predicate::str::contains("--allow-project-code"));
    }

    assert!(!marker.exists());
    assert!(!cache.path().join("false.db").exists());
    assert!(!cache.path().join("true.db").exists());

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "resolve",
            "--build",
            root.path().join("missing").to_str().unwrap(),
        ])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("permission denied"));
}

#[test]
fn compiler_precise_refuses_missing_consent_before_paths_pack_or_store() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("must-not-exist.db");
    Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_ALLOW_PROJECT_CODE", "1")
        .env("DEPGRAPH_RUST_COMPILER_PRECISE", "1")
        .args([
            "--store",
            store.to_str().unwrap(),
            "resolve",
            "--build",
            temp.path().join("missing-project").to_str().unwrap(),
            "--rust-compiler-precise",
            "--compiler-pack-requirement",
            temp.path().join("missing-pack.json").to_str().unwrap(),
        ])
        .assert()
        .code(4)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "--build`, `--allow-project-code`, and `--rust-compiler-precise",
        ));
    assert!(!store.exists());
}

fn write_buildable_crate(directory: &Path) {
    fs::create_dir_all(directory.join("src")).unwrap();
    fs::write(
        directory.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname='supervisor-fixture'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        directory.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"supervisor-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(directory.join("src/lib.rs"), "").unwrap();
}

fn write_generating_build_script(directory: &Path) {
    fs::write(
        directory.join("build.rs"),
        r#"fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/generated.rs"), "").unwrap();
}
"#,
    )
    .unwrap();
}

/// ビルドスクリプトを実行したパッケージ。ビルドするたびに 1 つ増える。
fn build_script_sources(store_path: &Path) -> Vec<String> {
    let store = depgraph_store::Store::open_read_only(store_path).unwrap();
    let current = store.current_snapshot_id().unwrap().unwrap();
    let snapshot = store.load_completed_snapshot(&current).unwrap();
    let mut sources = snapshot
        .edges
        .into_iter()
        .filter(|edge| edge.kind == "executes_build_script")
        .map(|edge| edge.source)
        .collect::<Vec<_>>();
    sources.sort_unstable();
    sources
}

fn resolve_build(store_path: &Path, root: &Path) -> assert_cmd::assert::Assert {
    Command::cargo_bin("depgraph")
        .unwrap()
        .arg("--store")
        .arg(store_path)
        .args(["resolve", "--build"])
        .arg(root)
        .args(["--allow-project-code", "--json"])
        .assert()
}

#[test]
fn build_accepts_a_package_inside_the_scanned_root_and_rejects_other_roots() {
    let temporary = tempfile::tempdir().unwrap();
    let monorepo = temporary.path().join("monorepo");
    let package = monorepo.join("apps/app");
    // 文字列としては monorepo で始まるが、別のディレクトリ。
    let sibling = temporary.path().join("monorepo-other");
    for directory in [&monorepo, &package, &sibling] {
        write_buildable_crate(directory);
    }
    let store_path = temporary.path().join("monorepo.sqlite");
    seed_safe_rust_scan(
        &store_path,
        &monorepo.canonicalize().unwrap(),
        "apps/app/Cargo.toml",
    );
    let inside = resolve_build(&store_path, &package).code(0);
    let report: serde_json::Value = serde_json::from_slice(&inside.get_output().stdout).unwrap();
    assert_eq!(report["data"]["status"], "completed", "{report}");
    assert_eq!(report["data"]["build_evidence"], "promoted", "{report}");
    let store = depgraph_store::Store::open_read_only(&store_path).unwrap();
    let promoted = store.current_snapshot_id().unwrap().unwrap();
    let scan_id = store
        .completed_snapshot(&promoted)
        .unwrap()
        .unwrap()
        .scan_id;
    assert_eq!(scan_id, "safe-rust-scan");
    drop(store);

    // 走査した root と同じでも配下でもない対象は、実行前に拒否する。
    for (name, scanned, target) in [
        ("sibling", &monorepo, &sibling),
        ("parent", &package, &monorepo),
    ] {
        let store_path = temporary.path().join(format!("{name}.sqlite"));
        seed_safe_rust_scan(&store_path, &scanned.canonicalize().unwrap(), "Cargo.toml");
        let current = |store: &depgraph_store::Store| store.current_snapshot_id().unwrap();
        let before = current(&depgraph_store::Store::open_read_only(&store_path).unwrap());
        assert!(before.is_some());
        resolve_build(&store_path, target)
            .code(2)
            .stderr(predicate::str::contains("not found"));
        let store = depgraph_store::Store::open_read_only(&store_path).unwrap();
        assert_eq!(current(&store), before, "{name}");
        assert!(store.latest_build_audit().unwrap().is_none(), "{name}");
    }
}

#[test]
fn build_below_the_scanned_root_is_linked_to_the_built_package() {
    let temporary = tempfile::tempdir().unwrap();
    let monorepo = temporary.path().join("monorepo");
    let store_path = temporary.path().join("monorepo.sqlite");
    // 中身がまったく同じパッケージでも、互いの結果を使い回さない。
    for directory in ["apps/app", "macro"] {
        let directory = monorepo.join(directory);
        write_buildable_crate(&directory);
        write_generating_build_script(&directory);
    }
    seed_safe_rust_scan(
        &store_path,
        &monorepo.canonicalize().unwrap(),
        "apps/app/Cargo.toml",
    );
    // 最初のパッケージに戻っても、スキャンし直さずにビルドできる。ビルドの結果は
    // 置き換わらず、重なっていく。
    for (directory, expected) in [
        ("apps/app", ["package:app"].as_slice()),
        ("macro", &["package:app", "package:macro"]),
        ("apps/app", &["package:app", "package:app", "package:macro"]),
    ] {
        resolve_build(&store_path, &monorepo.join(directory)).code(0);
        assert_eq!(build_script_sources(&store_path), expected, "{directory}");
    }
}

#[test]
fn a_workspace_and_its_member_can_be_built_from_one_scan() {
    let temporary = tempfile::tempdir().unwrap();
    let workspace = temporary.path().join("workspace");
    let store_path = temporary.path().join("workspace.sqlite");
    let member = workspace.join("member");
    write_buildable_crate(&workspace);
    write_buildable_crate(&member);
    write_generating_build_script(&member);
    // 名前をディレクトリと変えると、Cargo はどちらのビルドでも同じ名前を報告する。
    fs::write(
        member.join("Cargo.toml"),
        "[package]\nname='app-core'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        member.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app-core\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers=['member']\n\n[package]\nname='supervisor-fixture'\nversion='0.1.0'\nedition='2024'\n\n[dependencies]\napp-core={path='member'}\n",
    )
    .unwrap();
    fs::write(
        workspace.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app-core\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"supervisor-fixture\"\nversion = \"0.1.0\"\ndependencies = [\n \"app-core\",\n]\n",
    )
    .unwrap();
    seed_safe_rust_scan(
        &store_path,
        &workspace.canonicalize().unwrap(),
        "member/Cargo.toml",
    );
    for (index, root) in [&workspace, &member, &workspace].into_iter().enumerate() {
        resolve_build(&store_path, root).code(0);
        assert_eq!(
            build_script_sources(&store_path),
            vec!["package:app"; index + 1]
        );
    }
}

#[test]
fn consented_build_mode_runs_project_code_only_in_the_supervised_staging_area() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let marker = root.path().join("PROJECT_BUILD_EXECUTED");
    fs::write(
        root.path().join("Cargo.toml"),
        "[workspace]\nmembers=['macro']\nresolver='2'\n\n[package]\nname='supervisor-fixture'\nversion='0.1.0'\nedition='2024'\n\n[dependencies]\nfixture-macro={path='macro'}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"fixture-macro\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"supervisor-fixture\"\nversion = \"0.1.0\"\ndependencies = [\n \"fixture-macro\",\n]\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "use fixture_macro::Observed;\n#[derive(Observed)]\npub struct Fixture;\ninclude!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n",
    )
    .unwrap();
    fs::create_dir_all(root.path().join("macro/src")).unwrap();
    fs::write(
        root.path().join("macro/Cargo.toml"),
        "[package]\nname='fixture-macro'\nversion='0.1.0'\nedition='2024'\n\n[lib]\nproc-macro=true\n",
    )
    .unwrap();
    fs::write(
        root.path().join("macro/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro_derive(Observed)]\npub fn observed(_: TokenStream) -> TokenStream { TokenStream::new() }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("build.rs"),
        r#"fn main() {
    let supervised = std::path::PathBuf::from(std::env::var_os("DEPGRAPH_OUTPUT_DIR").unwrap());
    std::fs::write(supervised.join("PROJECT_BUILD_EXECUTED"), b"yes").unwrap();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("generated.rs"), b"pub const GENERATED: bool = true;\n").unwrap();
    println!("cargo:rustc-cfg=observed_cfg");
    println!("cargo:rustc-env=OBSERVED_ENV=hidden-env-value");
    println!("cargo:rustc-env=API_TOKEN=super-secret-token");
    println!("cargo:rustc-link-search=native={}", out.display());
    if cfg!(target_os = "windows") {
        println!("cargo:rustc-link-lib=dylib=kernel32");
    } else if cfg!(target_os = "macos") {
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
    } else {
        println!("cargo:rustc-link-lib=dylib=dl");
    }
}
"#,
    )
    .unwrap();

    let store_path = cache.path().join("graph.db");
    seed_safe_rust_scan(&store_path, root.path(), "Cargo.toml");

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("status: Completed"))
        .stdout(predicate::str::contains("project code executed: true"))
        .stdout(predicate::str::contains("build evidence: promoted"))
        .stdout(predicate::str::contains("build cache: stored"))
        .stderr(predicate::str::contains("network isolation"));

    assert!(!marker.exists());
    assert!(store_path.exists());
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(store.cache_entry_counts().unwrap().build, 1);
    assert!(
        store
            .recent_cache_events(20)
            .unwrap()
            .iter()
            .any(|event| event.layer == depgraph_store::CacheLayer::Build
                && event.outcome == "stored")
    );
    let audit = store.latest_build_audit().unwrap().unwrap().audit;
    let serialized = serde_json::to_string(&audit).unwrap();
    assert_eq!(audit["outcome"], "completed");
    assert_eq!(
        audit["toolchain_version"]
            .as_str()
            .unwrap()
            .split(' ')
            .next(),
        Some("cargo")
    );
    assert!(!serialized.contains(&root.path().to_string_lossy().to_string()));
    assert!(!serialized.contains("hidden-env-value"));
    assert!(!serialized.contains("super-secret-token"));
    if let Some(home) = std::env::var_os("HOME") {
        assert!(!serialized.contains(&home.to_string_lossy().to_string()));
    }
    assert!(!serialized.contains("depgraph-build-"));
    let snapshot = store.load_snapshot("safe-rust-scan").unwrap();
    assert!(
        !store
            .scan("safe-rust-scan")
            .unwrap()
            .unwrap()
            .project_code_executed
    );
    assert!(snapshot.nodes.iter().any(|node| {
        node.kind == "package_instance" && node.properties["safe_marker"] == "preserved"
    }));
    for kind in [
        "build_script_run",
        "build_output_directory",
        "proc_macro_binary",
        "native_library",
    ] {
        assert!(
            snapshot.nodes.iter().any(|node| node.kind == kind),
            "missing {kind}"
        );
    }
    for kind in [
        "executes_build_script",
        "generates_out_dir",
        "compiles_proc_macro",
        "links_native_library",
    ] {
        assert!(
            snapshot.edges.iter().any(|edge| edge.kind == kind),
            "missing {kind}"
        );
    }
    assert!(snapshot.coverage.project_code_executed);
    assert!(
        snapshot
            .coverage
            .completeness
            .iter()
            .any(|level| level == "build-observed")
    );
    let build_nodes_json = serde_json::to_string(
        &snapshot
            .nodes
            .iter()
            .filter(|node| node.properties["build_generated"] == true)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(!build_nodes_json.contains("hidden-env-value"));
    assert!(!build_nodes_json.contains("super-secret-token"));
    assert!(!build_nodes_json.contains(&root.path().to_string_lossy().to_string()));
    let first_snapshot_id = store.current_snapshot_id().unwrap().unwrap();
    let first_audit_run_id = audit["run_id"].as_str().unwrap().to_owned();
    drop(store);

    let export = || {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "export",
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        output.stdout
    };
    let cold_export = export();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("project code executed: false"))
        .stdout(predicate::str::contains("build evidence: reused"))
        .stdout(predicate::str::contains(
            "build cache lookup: hit (validated)",
        ))
        .stdout(predicate::str::contains("build cache: hit"));

    assert_eq!(export(), cold_export);
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(
        store.current_snapshot_id().unwrap().as_deref(),
        Some(first_snapshot_id.as_str())
    );
    assert_eq!(store.cache_entry_counts().unwrap().build, 1);
    assert_eq!(
        store.latest_build_audit().unwrap().unwrap().audit["run_id"],
        first_audit_run_id
    );
    assert!(
        store
            .recent_cache_events(20)
            .unwrap()
            .iter()
            .any(|event| event.layer == depgraph_store::CacheLayer::Build
                && event.outcome == "hit"
                && event.reason == "validated")
    );
    drop(store);

    let run_json = |arguments: &[&str]| {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .args(["--store", store_path.to_str().unwrap()])
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "args={arguments:?}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let doctor = run_json(&["doctor", "--details", "--json"]);
    assert_eq!(
        doctor["latest_attempt"]["profile_matrix"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(doctor["latest_attempt"]["profile_matrix"]["phase_coverage"]["static"].is_object());
    assert!(doctor["latest_attempt"]["profile_matrix"]["phase_coverage"]["build"].is_object());

    let legacy_export_path = root.path().join("profile-matrix-export.json");
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "export",
            "--format",
            "json",
            "--output",
            "profile-matrix-export.json",
        ])
        .assert()
        .success();
    let exported: serde_json::Value =
        serde_json::from_slice(&fs::read(&legacy_export_path).unwrap()).unwrap();
    assert_eq!(
        exported["graph"]["profile_matrix"]["schema_version"],
        "profile-matrix-v1"
    );
    assert!(
        exported["graph"]["profile_matrix"]["correlations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|correlation| correlation["status"] == "additional")
    );

    let deps = run_json(&["deps", "id:package:app", "--all", "--json"]);
    let steps = deps["data"]["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    assert!(steps.iter().all(|step| {
        step["effective_profile_id"].is_string()
            && step["correlation_status"] == "additional"
            && step["phase_coverage"]["build"].is_object()
    }));

    fs::write(
        root.path().join("src/lib.rs"),
        "use fixture_macro::Observed;\n#[derive(Observed)]\npub struct Fixture;\ninclude!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n// cache input changed\n",
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("build evidence was rejected"));
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(store.cache_entry_counts().unwrap().build, 1);
    assert_eq!(
        store.current_snapshot_id().unwrap().as_deref(),
        Some(first_snapshot_id.as_str())
    );
    assert!(
        store
            .recent_cache_events(20)
            .unwrap()
            .iter()
            .any(|event| event.layer == depgraph_store::CacheLayer::Build
                && event.outcome == "miss"
                && event.reason == "not-found")
    );
    drop(store);

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "resolve",
            "--build",
            root.path().join("missing").to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("does not exist"));
}

#[test]
fn build_layers_over_a_scan_that_kept_the_stored_snapshot() {
    use std::collections::BTreeMap;

    use depgraph_store::{CacheKey, CacheLayer, Store};

    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("project");
    write_buildable_crate(&root);
    let root = root.canonicalize().unwrap();
    let store_path = temporary.path().join("graph.sqlite");
    seed_safe_rust_scan(&store_path, &root, "Cargo.toml");
    let mut store = Store::open(&store_path).unwrap();
    let snapshot = store.current_snapshot_id().unwrap().unwrap();
    let dimension = |name: &str, value: &str| BTreeMap::from([(name.into(), value.into())]);
    let syntax = CacheKey::new(CacheLayer::Syntax, dimension("file_content", "unchanged"));
    let semantic = CacheKey::new(CacheLayer::Semantic, dimension("syntax_key", &syntax.key));
    for key in [&syntax, &semantic] {
        store
            .store_snapshot_cache(key, &snapshot, Some("safe-rust-scan"), None)
            .unwrap();
    }
    store.start_scan("again", &root, false).unwrap();
    let hit = store
        .lookup_scan_cache(&syntax, &semantic, "again")
        .unwrap()
        .unwrap();
    store
        .promote_validated_scan_cache_hit("again", &hit)
        .unwrap();
    assert_eq!(
        store.latest_successful_id().unwrap().as_deref(),
        Some("again")
    );
    assert_eq!(store.current_snapshot_id().unwrap(), Some(snapshot.clone()));
    drop(store);

    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .arg("--store")
        .arg(&store_path)
        .args(["resolve", "--build"])
        .arg(&root)
        .args(["--allow-project-code", "--json"])
        .assert()
        .code(0);
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(report["data"]["build_evidence"], "promoted", "{report}");
    let mut store = Store::open(&store_path).unwrap();
    let build = store.current_snapshot_id().unwrap().unwrap();
    let record = store.completed_snapshot(&build).unwrap().unwrap();
    assert_eq!(record.source_kind, "build");
    assert_eq!(record.parent_snapshot_id, Some(snapshot));

    // The build is kept as the latest one of the scan that it is based on.
    store
        .prune_anonymous_snapshots(depgraph_store::SnapshotRetentionOptions {
            keep_recent_anonymous: 0,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: depgraph_store::RetentionVacuumMode::None,
        })
        .unwrap();
    assert_eq!(store.current_snapshot_id().unwrap(), Some(build));
}

#[test]
fn best_effort_build_detects_original_source_mutation_and_rejects_evidence() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let mutation = root.path().join("SOURCE_MUTATED_BY_BUILD");
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='source-mutation-fixture'\nversion='0.1.0'\nedition='2024'\nbuild='build.rs'\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"source-mutation-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    fs::write(
        root.path().join("build.rs"),
        format!(
            "fn main() {{ std::fs::write({:?}, b\"mutated\").unwrap(); }}\n",
            mutation
        ),
    )
    .unwrap();
    seed_safe_rust_scan(&store_path, root.path(), "Cargo.toml");
    let original_snapshot_id = depgraph_store::Store::open(&store_path)
        .unwrap()
        .current_snapshot_id()
        .unwrap()
        .unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(4)
        .stdout(predicate::str::contains("status: SecurityFailed"))
        .stdout(predicate::str::contains("project code executed: true"))
        .stdout(predicate::str::contains(
            "source non-mutation guaranteed: false",
        ))
        .stdout(predicate::str::contains(
            "diagnostic: project-source-mutation-detected",
        ));

    assert!(
        mutation.exists(),
        "the fixture did not mutate the original source"
    );
    let store = depgraph_store::Store::open(&store_path).unwrap();
    assert_eq!(
        store.current_snapshot_id().unwrap().as_deref(),
        Some(original_snapshot_id.as_str())
    );
    assert_eq!(store.cache_entry_counts().unwrap().build, 0);
    let audit = store.latest_build_audit().unwrap().unwrap();
    assert_eq!(audit.audit["outcome"], "security_failed");
    assert_eq!(audit.audit["isolation"], "best-effort");
    assert_eq!(audit.audit["source_mutation"]["status"], "changed");
    assert_eq!(
        audit.audit["source_mutation"]["diagnostic"],
        "source_tree_changed"
    );
    assert_eq!(
        audit.audit["source_mutation"]["non_mutation_guaranteed"],
        false
    );
    assert_eq!(
        store.build_attempt(&audit.run_id).unwrap().unwrap().status,
        "security_failed"
    );
}

#[test]
fn failed_build_reports_bounded_stderr_tail_and_machine_readable_diagnostics() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='stderr-tail-fixture'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"stderr-tail-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "compile_error!(\"stderr tail fixture failure\");\n",
    )
    .unwrap();

    let json_run = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
            "--json",
        ])
        .assert()
        .code(3);
    let report: serde_json::Value = serde_json::from_slice(&json_run.get_output().stdout).unwrap();
    let data = &report["data"];
    assert_eq!(data["status"], "failed");
    assert_eq!(data["diagnostic"], "build-child-failed");
    assert_ne!(data["exit_code"].as_i64().unwrap(), 0);
    let tail = data["stderr_tail"].as_str().unwrap();
    assert!(
        tail.contains("stderr tail fixture failure"),
        "the retained stderr tail must carry the child failure reason: {tail}"
    );
    let log_path = PathBuf::from(data["log_path"].as_str().unwrap());
    assert!(
        fs::read_to_string(&log_path)
            .unwrap()
            .contains("stderr tail fixture failure"),
        "the retained stderr log must carry the child failure reason: {}",
        log_path.display()
    );

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("status: Failed"))
        .stdout(predicate::str::contains("diagnostic: build-child-failed"))
        .stdout(predicate::str::contains("stderr log: "))
        .stderr(predicate::str::contains(
            "--- build stderr (redacted tail) ---",
        ))
        .stderr(predicate::str::contains("stderr tail fixture failure"));
}

#[cfg(unix)]
#[test]
fn cli_cancellation_stops_the_supervised_build_and_retains_the_safe_snapshot() {
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let ready = cache.path().join("BUILD_READY");
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='cancel-fixture'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"cancel-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    fs::write(
        root.path().join("build.rs"),
        format!(
            "fn main() {{ std::fs::write({:?}, b\"ready\").unwrap(); std::thread::sleep(std::time::Duration::from_secs(60)); }}\n",
            ready.to_string_lossy()
        ),
    )
    .unwrap();
    seed_safe_rust_scan(&store_path, root.path(), "Cargo.toml");

    let child = std::process::Command::new(env!("CARGO_BIN_EXE_depgraph"))
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(30);
    while !ready.exists() && Instant::now() < ready_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ready.exists(),
        "supervised build never reached its cancellation fixture"
    );
    let signal = std::process::Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(signal.success());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stdout).contains("status: Cancelled"));

    let store = depgraph_store::Store::open(&store_path).unwrap();
    let audit = store.latest_build_audit().unwrap().unwrap();
    assert_eq!(audit.audit["outcome"], "cancelled");
    let attempt = store.build_attempt(&audit.run_id).unwrap().unwrap();
    assert_eq!(attempt.status, "cancelled");
    let snapshot = store.load_snapshot("safe-rust-scan").unwrap();
    assert!(
        snapshot
            .nodes
            .iter()
            .all(|node| node.properties["build_generated"] != true)
    );
}

#[test]
fn daemon_cli_reports_completed_attempt_and_stops_cleanly() {
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    fn watch_test_timeout() -> Duration {
        let default_secs = if cfg!(target_os = "macos") { 120 } else { 10 };
        match std::env::var("DEPGRAPH_TEST_WATCH_TIMEOUT_SECS") {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Duration::from_secs(default_secs)
                } else {
                    let secs: u64 = trimmed
                        .parse()
                        .expect("DEPGRAPH_TEST_WATCH_TIMEOUT_SECS must be a positive integer");
                    assert!(
                        secs > 0,
                        "DEPGRAPH_TEST_WATCH_TIMEOUT_SECS must be greater than 0"
                    );
                    Duration::from_secs(secs)
                }
            }
            Err(std::env::VarError::NotPresent) => Duration::from_secs(default_secs),
            Err(error) => panic!("failed to read DEPGRAPH_TEST_WATCH_TIMEOUT_SECS: {error}"),
        }
    }

    struct ChildGuard(Option<std::process::Child>);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = Path::new("graph.db");
    let status_path = cache.path().join("graph.db.daemon-status.json");
    let mut child = ChildGuard(Some(
        std::process::Command::new(env!("CARGO_BIN_EXE_depgraph"))
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "daemon",
                "start",
                root.path().to_str().unwrap(),
                "--json",
            ])
            .current_dir(cache.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));

    let startup_deadline = Instant::now() + Duration::from_secs(10);
    while !status_path.exists() {
        let Some(remaining) = startup_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
    assert!(status_path.exists(), "daemon did not publish its status");
    fs::write(root.path().join("watched.rs"), "fn watched() {}\n").unwrap();

    let watch_timeout = watch_test_timeout();
    let watch_deadline = Instant::now() + watch_timeout;
    let mut completed = None;
    loop {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_depgraph"))
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "daemon",
                "status",
                root.path().to_str().unwrap(),
                "--json",
            ])
            .current_dir(cache.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if status["last_completed_attempt"].is_object() {
            completed = Some(status);
            break;
        }
        let Some(remaining) = watch_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
    let completed = completed.unwrap_or_else(|| {
        panic!(
            "daemon did not complete the watched scan within {}s",
            watch_timeout.as_secs()
        )
    });
    assert_eq!(completed["phase"], "idle");
    assert_eq!(
        completed["last_completed_attempt"]["changes"][0]["new_path"],
        "watched.rs"
    );

    let stopped = std::process::Command::new(env!("CARGO_BIN_EXE_depgraph"))
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "daemon",
            "stop",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .current_dir(cache.path())
        .output()
        .unwrap();
    assert!(stopped.status.success());
    let stopped_status: serde_json::Value = serde_json::from_slice(&stopped.stdout).unwrap();
    assert_eq!(stopped_status["phase"], "stopped");

    let output = child.0.take().unwrap().wait_with_output().unwrap();
    assert!(output.status.success());
    let start_status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(start_status["phase"], "stopped");
    assert!(start_status.get("root").is_none());
    assert!(start_status.get("last_watcher_error").is_none());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains(root.path().to_string_lossy().as_ref()));
    assert!(!stdout.contains("watcher error"));
}

#[test]
fn daemon_status_reads_only_the_status_file_and_projects_safe_json() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("missing.db");
    let status_path = cache.path().join("missing.db.daemon-status.json");
    let original = serde_json::to_vec(&json!({
        "schema_version": "daemon-status-v1",
        "root": root.path().canonicalize().unwrap(),
        "phase": "idle",
        "started_at": "2026-08-06T00:00:00Z",
        "stopped_at": null,
        "debounce_milliseconds": 100,
        "pending_change_count": 0,
        "active_attempt_id": null,
        "last_completed_attempt": null,
        "last_failed_attempt": null,
        "last_cancelled_attempt": null,
        "last_watcher_error": "CLI_DAEMON_SECRET /private/watcher",
        "recovered_attempts": {"scan_attempt_ids": [], "build_attempt_ids": []}
    }))
    .unwrap();
    fs::write(&status_path, &original).unwrap();

    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "daemon",
            "status",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["phase"], "idle");
    assert!(status.get("root").is_none());
    assert!(status.get("last_watcher_error").is_none());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CLI_DAEMON_SECRET"));

    let human = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "daemon",
            "status",
            root.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("daemon: idle"));
    assert!(human.contains("pending changes: 0"));
    assert!(!human.contains("CLI_DAEMON_SECRET"));
    assert!(!human.contains("/private/watcher"));
    assert!(!human.contains(root.path().to_string_lossy().as_ref()));
    assert!(!human.contains("root:"));
    assert!(!human.contains("watcher error:"));

    assert!(!store.exists());
    assert_eq!(fs::read(status_path).unwrap(), original);
}

#[test]
fn daemon_stop_rejects_stale_status_without_waiting_for_the_timeout() {
    use std::{process::Stdio, thread, time::Duration};

    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    let status_path = cache.path().join("graph.db.daemon-status.json");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_depgraph"))
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "daemon",
            "start",
            root.path().to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..1_000 {
        if status_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(status_path.exists(), "daemon did not publish its status");
    child.kill().unwrap();
    child.wait().unwrap();
    let _foreground_writer = depgraph_core::acquire_store_writer_lock(&store_path).unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "daemon",
            "stop",
            root.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("daemon status").and(predicate::str::contains("stale")));
}

#[test]
fn failed_rust_build_correlation_finalizes_the_attempt_without_promoting_a_delta() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='correlation-fixture'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"correlation-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    fs::write(
        root.path().join("build.rs"),
        "fn main() { let out = std::path::PathBuf::from(std::env::var_os(\"OUT_DIR\").unwrap()); std::fs::write(out.join(\"observed.txt\"), b\"observed\").unwrap(); }\n",
    )
    .unwrap();
    seed_safe_rust_scan(&store_path, root.path(), "unrelated/Cargo.toml");

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(4)
        .stderr(predicate::str::contains(
            "build observation could not be correlated",
        ));

    let store = depgraph_store::Store::open(&store_path).unwrap();
    let audit = store.latest_build_audit().unwrap().unwrap();
    let attempt = store.build_attempt(&audit.run_id).unwrap().unwrap();
    assert_eq!(attempt.status, "security_failed");
    assert_eq!(
        attempt.error.as_deref(),
        Some("build-observation-correlation-failed")
    );
    assert_eq!(
        store.current_build_attempt_id("safe-rust-scan").unwrap(),
        None
    );
    let snapshot = store.load_snapshot("safe-rust-scan").unwrap();
    assert!(
        snapshot
            .nodes
            .iter()
            .all(|node| node.properties["build_generated"] != true)
    );
}

#[test]
fn resolve_requires_the_explicit_build_mode_selector() {
    let root = tempfile::tempdir().unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "resolve",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--build"));

    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["resolve", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--build"))
        .stdout(predicate::str::contains("--allow-project-code"))
        .stdout(predicate::str::contains("--json"))
        .stdout(predicate::str::contains("untrusted project code"))
        .stdout(predicate::str::contains("depgraph.build"))
        .stdout(predicate::str::contains("node <entrypoint>"))
        .stdout(predicate::str::contains("NEXT_ADAPTER_PATH"));
}

#[test]
fn resolve_missing_web_build_plan_prints_a_copyable_template() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("package.json"), "{\"name\":\"fixture\"}\n").unwrap();
    let store = root.path().join("store.sqlite");
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "resolve",
            "--build",
            root.path().to_str().unwrap(),
            "--allow-project-code",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "package.json has no versioned depgraph.build execution plan",
        ))
        .stderr(predicate::str::contains("scripts/depgraph-build.mjs"))
        .stderr(predicate::str::contains("depgraph resolve --help"));
}

#[cfg(unix)]
fn write_worker(path: &std::path::Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;

    fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).unwrap();
}

#[cfg(unix)]
fn fixture_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.test/fixture\n\ngo 1.26.1\n",
    )
    .unwrap();
    root
}

#[cfg(unix)]
const PARSE_ARGS: &str = r#"
root=''
scan=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) root="$2"; shift 2 ;;
    --scan-id) scan="$2"; shift 2 ;;
    *) shift ;;
  esac
done
"#;

#[cfg(unix)]
fn common_event(event: &str, seq: u64, payload: &str, extra_arguments: &str) -> String {
    format!(
        r#"printf '{{"event":"{event}","protocol_version":"1.0","scan_id":"%s","adapter":"go","adapter_version":"0.1.0","seq":{seq}{payload}}}\n' "$scan"{extra_arguments}"#
    )
}

#[cfg(unix)]
fn complete_worker(node_id: &str) -> String {
    let coverage = r#"{"profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,"dependency_sites":0,"resolved":0,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,"project_code_executed":false,"completeness":["syntax-complete"],"reasons":[]}"#;
    [
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
        common_event(
            "node_upsert",
            3,
            &format!(r#", "node":{{"id":"{node_id}","kind":"file","locator":"file://go.mod","properties":{{}}}}"#),
            "",
        ),
        common_event(
            "file_completed",
            4,
            r#", "path":"go.mod","discovered_sites":0,"emitted_sites":0,"skipped":false"#,
            "",
        ),
        common_event(
            "profile_completed",
            5,
            &format!(r#", "profile_id":"go:test","coverage":{coverage}"#),
            "",
        ),
        common_event(
            "scan_completed",
            6,
            &format!(r#", "coverage":{coverage}"#),
            "",
        ),
    ]
    .join("\n")
}

#[cfg(unix)]
#[test]
fn changing_source_during_unit_execution_never_promotes_a_mixed_snapshot() {
    for no_cache in [false, true] {
        let root = fixture_root();
        let cache = tempfile::tempdir().unwrap();
        fs::write(root.path().join("main.go"), "package fixture\n").unwrap();
        let worker = cache.path().join("worker");
        let version = "if [ \"${1-}\" = '--version' ]; then printf 'depgraph-go-worker 0.1.0 (protocol 1.0)\\n'; exit 0; fi\n";
        write_worker(
            &worker,
            &format!("{version}{}", complete_worker("file:fixture")),
        );
        let store_path = cache.path().join("store.sqlite");
        let baseline = scan_with_worker(root.path(), &store_path, &worker, false);
        assert!(
            baseline.status.success(),
            "{}",
            String::from_utf8_lossy(&baseline.stderr)
        );
        let baseline_snapshot = depgraph_store::Store::open(&store_path)
            .unwrap()
            .current_snapshot_id()
            .unwrap();
        let changed_worker = complete_worker("file:fixture").replacen(
            PARSE_ARGS,
            &format!("{PARSE_ARGS}\nprintf '// changed during scan\\n' >> \"$root/main.go\"\n"),
            1,
        );
        write_worker(&worker, &format!("{version}{changed_worker}"));
        let mut command = Command::cargo_bin("depgraph").unwrap();
        command.env("DEPGRAPH_GO_WORKER", &worker).args([
            "--store",
            store_path.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ]);
        if no_cache {
            command.arg("--no-cache");
        }
        let changed = command.output().unwrap();
        assert_eq!(
            changed.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&changed.stderr)
        );
        let changed: serde_json::Value = serde_json::from_slice(&changed.stdout).unwrap();
        assert_eq!(changed["status"], "partial");
        assert!(
            changed["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| diagnostic["code"] == "analysis-input-changed")
        );
        let store = depgraph_store::Store::open(&store_path).unwrap();
        assert_eq!(store.current_snapshot_id().unwrap(), baseline_snapshot);
    }
}

#[cfg(unix)]
fn coverage(sites: u64, resolved: u64, unresolved: u64) -> String {
    format!(
        r#"{{"profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,"dependency_sites":{sites},"resolved":{resolved},"candidates":0,"external":0,"unresolved":{unresolved},"unsupported_syntax":0,"project_code_executed":false,"completeness":["syntax-complete"],"reasons":[]}}"#
    )
}

#[cfg(unix)]
fn graph_worker(reverse_payload_order: bool) -> String {
    let mut payload = [
        (
            "node_upsert",
            r#", "node":{"id":"file:source","kind":"file","locator":"file://go.mod","display_name":"go.mod","properties":{"path":"go.mod"}}"#.to_owned(),
        ),
        (
            "node_upsert",
            r#", "node":{"id":"file:one","kind":"file","locator":"file://src/shared-one.go","display_name":"shared","properties":{"path":"src/shared-one.go"}}"#.to_owned(),
        ),
        (
            "node_upsert",
            r#", "node":{"id":"file:two","kind":"file","locator":"file://src/shared-two.go","display_name":"shared","properties":{"path":"src/shared-two.go"}}"#.to_owned(),
        ),
        (
            "dependency_site",
            r#", "site":{"id":"site:one","source":"file:source","kind":"import","specifier":"./src/shared-one","resolution_status":"resolved","target_ids":["file:one"],"profile_id":"go:test","condition":{"op":"all","conditions":[]},"precision":"exact","evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":"go.mod","start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}}]}"#.to_owned(),
        ),
        (
            "dependency_site",
            r#", "site":{"id":"site:two","source":"file:source","kind":"import","specifier":"./src/shared-two","resolution_status":"resolved","target_ids":["file:two"],"profile_id":"go:test","condition":{"op":"all","conditions":[]},"precision":"exact","evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":"go.mod","start_line":1,"start_column":2,"end_line":1,"end_column":3,"properties":{}}]}"#.to_owned(),
        ),
        (
            "edge_upsert",
            r#", "edge":{"id":"edge:one","source":"file:source","target":"file:one","kind":"imports","site_id":"site:one","phase":"source","environment":"host","profile_id":"go:test","condition":{"op":"all","conditions":[]},"resolution_status":"resolved","precision":"exact","generated":false,"evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":"go.mod","start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}}]}"#.to_owned(),
        ),
        (
            "edge_upsert",
            r#", "edge":{"id":"edge:two","source":"file:source","target":"file:two","kind":"imports","site_id":"site:two","phase":"source","environment":"host","profile_id":"go:test","condition":{"op":"all","conditions":[]},"resolution_status":"resolved","precision":"exact","generated":false,"evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":"go.mod","start_line":1,"start_column":2,"end_line":1,"end_column":3,"properties":{}}]}"#.to_owned(),
        ),
    ];
    if reverse_payload_order {
        payload.reverse();
    }

    let summary = coverage(2, 2, 0);
    let mut lines = vec![
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
    ];
    lines.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, (event, payload))| common_event(event, index as u64 + 3, payload, "")),
    );
    lines.extend([
        common_event(
            "file_completed",
            10,
            r#", "path":"go.mod","discovered_sites":2,"emitted_sites":2,"skipped_sites":0,"skipped":false"#,
            "",
        ),
        common_event(
            "profile_completed",
            11,
            &format!(r#", "profile_id":"go:test","coverage":{summary}"#),
            "",
        ),
        common_event(
            "scan_completed",
            12,
            &format!(r#", "coverage":{summary}"#),
            "",
        ),
    ]);
    lines.join("\n")
}

#[cfg(unix)]
struct SemanticGraphFixture {
    worker: String,
    alpha_id: String,
    beta_id: String,
    only_symbol_id: String,
    shared_type_id: String,
    only_type_id: String,
    alpha_beta_edge_id: String,
}

#[cfg(unix)]
fn semantic_graph_worker() -> SemanticGraphFixture {
    use depgraph_protocol::stable_id_from_value;
    use serde_json::json;

    const PACKAGE_LOCATOR: &str = "go:example.test/fixture@workspace#example.test/fixture";
    const PROFILE_ID: &str = "go:test";

    let summary = coverage(2, 2, 0);
    let symbol_identity = |resolver_identity: &str| {
        json!({
            "identity_kind": "named",
            "language": "go",
            "package_locator": PACKAGE_LOCATOR,
            "resolver_identity": resolver_identity,
            "symbol_kind": "function"
        })
    };
    let type_identity = |resolver_identity: &str| {
        json!({
            "language": "go",
            "package_locator": PACKAGE_LOCATOR,
            "resolver_identity": resolver_identity,
            "type_kind": "named"
        })
    };

    let alpha_identity = symbol_identity("example.test/fixture.Alpha");
    let beta_identity = symbol_identity("example.test/fixture.Beta");
    let only_symbol_identity = symbol_identity("example.test/fixture.OnlySymbol");
    let shared_type_identity = type_identity("example.test/fixture.Shared");
    let only_type_identity = type_identity("example.test/fixture.OnlyType");
    let alpha_id = stable_id_from_value("symbol", &alpha_identity);
    let beta_id = stable_id_from_value("symbol", &beta_identity);
    let only_symbol_id = stable_id_from_value("symbol", &only_symbol_identity);
    let shared_type_id = stable_id_from_value("type", &shared_type_identity);
    let only_type_id = stable_id_from_value("type", &only_type_identity);

    let semantic_evidence = |line: u64| {
        json!([{
            "kind": "semantic",
            "extractor": "go-types",
            "extractor_version": "1.0",
            "path": "main.go",
            "start_line": line,
            "start_column": 2,
            "end_line": line,
            "end_column": 18,
            "detail": "resolved calls",
            "properties": {"relation": "calls"}
        }])
    };
    let condition = json!({"op": "all", "conditions": []});
    let alpha_evidence = semantic_evidence(10);
    let beta_evidence = semantic_evidence(20);

    let site_id = |source: &str, line: u64| {
        stable_id_from_value(
            "site",
            &json!({
                "condition": condition,
                "kind": "call",
                "path": "main.go",
                "profile_id": PROFILE_ID,
                "source": source,
                "span": {
                    "end_column": 18,
                    "end_line": line,
                    "start_column": 2,
                    "start_line": line
                }
            }),
        )
    };
    let alpha_beta_site_id = site_id(&alpha_id, 10);
    let beta_alpha_site_id = site_id(&beta_id, 20);
    let edge_id = |site_id: &str, target: &str| {
        stable_id_from_value(
            "edge",
            &json!({"kind": "calls", "site_id": site_id, "target": target}),
        )
    };
    let alpha_beta_edge_id = edge_id(&alpha_beta_site_id, &beta_id);
    let beta_alpha_edge_id = edge_id(&beta_alpha_site_id, &alpha_id);

    let mut lines = vec![
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
    ];

    let semantic_properties = |kind: &str, identity: serde_json::Value| {
        let mut properties = json!({
            "language": "go",
            "package_locator": PACKAGE_LOCATOR,
            "canonical_identity": identity
        });
        properties[kind] = if kind == "symbol_kind" {
            json!("function")
        } else {
            json!("named")
        };
        properties
    };
    let mut nodes = [
        json!({
            "id": alpha_id,
            "kind": "symbol",
            "locator": "go://example.test/fixture.Alpha",
            "display_name": "Shared",
            "properties": semantic_properties("symbol_kind", alpha_identity)
        }),
        json!({
            "id": beta_id,
            "kind": "symbol",
            "locator": "go://example.test/fixture.Beta",
            "display_name": "Shared",
            "properties": semantic_properties("symbol_kind", beta_identity)
        }),
        json!({
            "id": only_symbol_id,
            "kind": "symbol",
            "locator": "go://example.test/fixture.OnlySymbol",
            "display_name": "OnlySymbol",
            "properties": semantic_properties("symbol_kind", only_symbol_identity)
        }),
        json!({
            "id": shared_type_id,
            "kind": "type",
            "locator": "go://example.test/fixture.Shared",
            "display_name": "Shared",
            "properties": semantic_properties("type_kind", shared_type_identity)
        }),
        json!({
            "id": only_type_id,
            "kind": "type",
            "locator": "go://example.test/fixture.OnlyType",
            "display_name": "OnlyType",
            "properties": semantic_properties("type_kind", only_type_identity)
        }),
    ];
    nodes.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    for (index, node) in nodes.iter().enumerate() {
        lines.push(common_event(
            "node_upsert",
            index as u64 + 3,
            &format!(r#", "node":{node}"#),
            "",
        ));
    }

    let mut sites = [
        json!({
            "id": alpha_beta_site_id,
            "source": alpha_id,
            "kind": "call",
            "specifier": "Beta",
            "resolution_status": "resolved",
            "target_ids": [beta_id],
            "profile_id": PROFILE_ID,
            "condition": condition,
            "precision": "exact",
            "evidence": alpha_evidence
        }),
        json!({
            "id": beta_alpha_site_id,
            "source": beta_id,
            "kind": "call",
            "specifier": "Alpha",
            "resolution_status": "resolved",
            "target_ids": [alpha_id],
            "profile_id": PROFILE_ID,
            "condition": condition,
            "precision": "exact",
            "evidence": beta_evidence
        }),
    ];
    sites.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    for (index, site) in sites.iter().enumerate() {
        lines.push(common_event(
            "dependency_site",
            index as u64 + 8,
            &format!(r#", "site":{site}"#),
            "",
        ));
    }

    let mut edges = [
        json!({
            "id": alpha_beta_edge_id,
            "source": alpha_id,
            "target": beta_id,
            "kind": "calls",
            "site_id": alpha_beta_site_id,
            "phase": "semantic",
            "environment": "host",
            "profile_id": PROFILE_ID,
            "condition": condition,
            "resolution_status": "resolved",
            "precision": "exact",
            "generated": false,
            "evidence": alpha_evidence
        }),
        json!({
            "id": beta_alpha_edge_id,
            "source": beta_id,
            "target": alpha_id,
            "kind": "calls",
            "site_id": beta_alpha_site_id,
            "phase": "semantic",
            "environment": "host",
            "profile_id": PROFILE_ID,
            "condition": condition,
            "resolution_status": "resolved",
            "precision": "exact",
            "generated": false,
            "evidence": beta_evidence
        }),
    ];
    edges.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    for (index, edge) in edges.iter().enumerate() {
        lines.push(common_event(
            "edge_upsert",
            index as u64 + 10,
            &format!(r#", "edge":{edge}"#),
            "",
        ));
    }
    lines.extend([
        common_event(
            "file_completed",
            12,
            r#", "path":"main.go","discovered_sites":2,"emitted_sites":2,"skipped_sites":0,"skipped":false"#,
            "",
        ),
        common_event(
            "profile_completed",
            13,
            &format!(r#", "profile_id":"go:test","coverage":{summary}"#),
            "",
        ),
        common_event(
            "scan_completed",
            14,
            &format!(r#", "coverage":{summary}"#),
            "",
        ),
    ]);
    SemanticGraphFixture {
        worker: lines.join("\n"),
        alpha_id,
        beta_id,
        only_symbol_id,
        shared_type_id,
        only_type_id,
        alpha_beta_edge_id,
    }
}

#[cfg(unix)]
fn unresolved_worker() -> String {
    let summary = coverage(1, 0, 1);
    [
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
        common_event(
            "node_upsert",
            3,
            r#", "node":{"id":"file:source","kind":"file","locator":"file://go.mod","display_name":"go.mod","properties":{"path":"go.mod"}}"#,
            "",
        ),
        common_event(
            "node_upsert",
            4,
            r#", "node":{"id":"unknown:go","kind":"unknown_target","locator":"unknown://go","display_name":"unknown Go target","properties":{}}"#,
            "",
        ),
        common_event(
            "dependency_site",
            5,
            r#", "site":{"id":"site:missing","source":"file:source","kind":"import","specifier":"example.test/missing","resolution_status":"unresolved","target_ids":["unknown:go"],"profile_id":"go:test","condition":{"op":"all","conditions":[]},"precision":"exact","reason":"package_not_found","evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":"go.mod","start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}}]}"#,
            "",
        ),
        common_event(
            "edge_upsert",
            6,
            r#", "edge":{"id":"edge:missing","source":"file:source","target":"unknown:go","kind":"imports","site_id":"site:missing","phase":"source","environment":"host","profile_id":"go:test","condition":{"op":"all","conditions":[]},"resolution_status":"unresolved","precision":"exact","generated":false,"evidence":[{"kind":"source","extractor":"fixture","extractor_version":"1.0","path":"go.mod","start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}}]}"#,
            "",
        ),
        common_event(
            "file_completed",
            7,
            r#", "path":"go.mod","discovered_sites":1,"emitted_sites":1,"skipped_sites":0,"skipped":false"#,
            "",
        ),
        common_event(
            "profile_completed",
            8,
            &format!(r#", "profile_id":"go:test","coverage":{summary}"#),
            "",
        ),
        common_event(
            "scan_completed",
            9,
            &format!(r#", "coverage":{summary}"#),
            "",
        ),
    ]
    .join("\n")
}

#[cfg(unix)]
fn scan_with_worker(
    root: &std::path::Path,
    store: &std::path::Path,
    worker: &std::path::Path,
    strict: bool,
) -> std::process::Output {
    let mut command = Command::cargo_bin("depgraph").unwrap();
    command.env("DEPGRAPH_GO_WORKER", worker).args([
        "--store",
        store.to_str().unwrap(),
        "scan",
        root.to_str().unwrap(),
    ]);
    if strict {
        command.arg("--strict");
    }
    command.arg("--json").output().unwrap()
}

#[cfg(unix)]
fn rust_fixture_root(worker_timeout_seconds: u64) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='rust-failure-fixture'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".depgraph.toml"),
        format!("schema_version = 1\n[scan]\nworker_timeout_seconds = {worker_timeout_seconds}\n"),
    )
    .unwrap();
    root
}

#[cfg(unix)]
fn rust_common_event(event: &str, seq: u64, payload: &str, extra_arguments: &str) -> String {
    format!(
        r#"printf '{{"event":"{event}","protocol_version":"1.0","scan_id":"%s","adapter":"rust","adapter_version":"0.1.0","seq":{seq}{payload}}}\n' "$scan"{extra_arguments}"#
    )
}

#[cfg(unix)]
fn rust_failure_worker(action: &str, stderr: &str) -> String {
    [
        PARSE_ARGS.to_owned(),
        rust_common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        rust_common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"rust:test","language":"rust","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
        rust_common_event(
            "node_upsert",
            3,
            r#", "node":{"id":"file:rust-prefix","kind":"file","locator":"file://Cargo.toml","properties":{}}"#,
            "",
        ),
        format!("printf '%s' {stderr:?} >&2"),
        action.to_owned(),
    ]
    .join("\n")
}

#[cfg(unix)]
fn rust_typed_backend_failure_worker() -> String {
    let coverage = r#"{"profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,"dependency_sites":0,"resolved":0,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,"project_code_executed":false,"completeness":["syntax-complete"],"reasons":["rust-hir-backend-failure"]}"#;
    [
        PARSE_ARGS.to_owned(),
        rust_common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        rust_common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"rust:test","language":"rust","features":[],"environment":{},"properties":{"analysis":"syntax","rust_hir_status":"failed"}}"#,
            "",
        ),
        rust_common_event(
            "file_completed",
            3,
            r#", "path":"Cargo.toml","discovered_sites":0,"emitted_sites":0,"skipped_sites":0,"skipped":false"#,
            "",
        ),
        rust_common_event(
            "profile_completed",
            4,
            &format!(r#", "profile_id":"rust:test","coverage":{coverage}"#),
            "",
        ),
        rust_common_event(
            "scan_completed",
            5,
            &format!(r#", "coverage":{coverage}"#),
            "",
        ),
    ]
    .join("\n")
}

#[cfg(unix)]
fn scan_with_rust_worker(
    root: &std::path::Path,
    store: &std::path::Path,
    worker: &std::path::Path,
) -> std::process::Output {
    Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_RUST_WORKER", worker)
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn failed_attempt_keeps_partial_graph_without_replacing_latest_success() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let complete = temp.path().join("complete.sh");
    write_worker(&complete, &complete_worker("file:normal"));
    let first = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_GO_WORKER", &complete)
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        first.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );

    let partial = temp.path().join("partial.sh");
    let partial_body = [
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
        common_event(
            "node_upsert",
            3,
            r#", "node":{"id":"file:partial","kind":"file","locator":"file://partial.go","properties":{}}"#,
            "",
        ),
        "printf 'not-json\\n'".to_owned(),
    ]
    .join("\n");
    write_worker(&partial, &partial_body);
    let failed = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_GO_WORKER", &partial)
        .args([
            "--store",
            store.to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(3));
    let failed_json: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(failed_json["status"], "partial");
    let partial_scan = failed_json["scan_id"].as_str().unwrap();

    let latest = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "export",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(latest.status.success());
    let latest = String::from_utf8(latest.stdout).unwrap();
    assert!(latest.contains("file:normal"));
    assert!(!latest.contains("file:partial"));

    let partial_selector = format!("attempt:{partial_scan}");
    let partial_export = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "--scan-id",
            &partial_selector,
            "export",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(partial_export.status.success());
    assert!(
        String::from_utf8(partial_export.stdout)
            .unwrap()
            .contains("file:partial")
    );

    // Incomplete staging graphs require the explicit attempt selector.
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "--scan-id",
            partial_scan,
            "export",
            "--format",
            "json",
        ])
        .assert()
        .code(2);
    for all in [false, true] {
        let mut command = Command::cargo_bin("depgraph").unwrap();
        command.args([
            "--store",
            store.to_str().unwrap(),
            "--scan-id",
            &partial_selector,
            "deps",
            "file:partial",
            "--json",
        ]);
        if all {
            command.arg("--all");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value["partial"]["contract_version"],
            "depgraph-partial-result-v1"
        );
        assert_eq!(value["partial"]["analysis_complete"], false);
        assert_eq!(value["partial"]["attempt_id"], partial_scan);
        if !all {
            assert_eq!(
                value["serialized_output_bytes"].as_u64().unwrap() as usize,
                String::from_utf8_lossy(&output.stdout).trim().len()
            );
        }
    }
    let health = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "--scan-id",
            &partial_selector,
            "health",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        health.status.success(),
        "{}",
        String::from_utf8_lossy(&health.stderr)
    );
    let health: serde_json::Value = serde_json::from_slice(&health.stdout).unwrap();
    assert_eq!(health["partial"]["analysis_complete"], false);

    let doctor = Command::cargo_bin("depgraph")
        .unwrap()
        .args(["--store", store.to_str().unwrap(), "doctor", "--json"])
        .output()
        .unwrap();
    let doctor: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doctor["latest_attempt"]["status"], "partial");
}

#[cfg(unix)]
#[test]
fn rust_worker_failures_are_partial_exit_three_and_canonically_stable() {
    let root = rust_fixture_root(10);
    let timeout_root = rust_fixture_root(1);
    let temp = tempfile::tempdir().unwrap();
    let scenarios = [
        ("panic", "exit 101", "volatile-panic-stderr", "nonzero-exit"),
        (
            "stderr-spoof",
            "exit 101",
            "timed out; security policy; volatile stderr",
            "nonzero-exit",
        ),
        ("path-spoof", "exit 101", "ordinary stderr", "nonzero-exit"),
        (
            "timeout",
            "exec sleep 10",
            "volatile-timeout-stderr",
            "timeout",
        ),
        (
            "malformed",
            "printf 'not-json\\n'",
            "volatile-malformed-stderr",
            "malformed-protocol",
        ),
        (
            "nonzero-malformed",
            "printf 'not-json\\n'; exit 101",
            "volatile-nonzero-malformed-stderr",
            "nonzero-exit",
        ),
    ];
    let mut first_nonzero = None;

    for (name, action, raw_stderr, expected_kind) in scenarios {
        let worker = if name == "path-spoof" {
            let directory = temp.path().join("timed out security policy");
            fs::create_dir(&directory).unwrap();
            directory.join("worker.sh")
        } else {
            temp.path().join(format!("{name}-worker.sh"))
        };
        write_worker(&worker, &rust_failure_worker(action, raw_stderr));
        let store = temp.path().join(format!("{name}.db"));
        let scan_root = if name == "timeout" {
            timeout_root.path()
        } else {
            root.path()
        };
        let output = scan_with_rust_worker(scan_root, &store, &worker);
        assert_eq!(
            output.status.code(),
            Some(3),
            "scenario={name}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "partial", "scenario={name}");
        assert!(
            !report["coverage"]["completeness"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("semantic-complete")),
            "scenario={name}"
        );
        let stable_reason = format!("worker-failure:rust:{expected_kind}");
        assert!(
            report["coverage"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&serde_json::Value::String(stable_reason.clone())),
            "scenario={name}: {}",
            report["coverage"]
        );
        let failure = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == "worker-failure")
            .unwrap();
        assert_eq!(failure["message"], stable_reason);
        let canonical = serde_json::json!({
            "coverage": report["coverage"],
            "diagnostics": report["diagnostics"],
        });
        let serialized = serde_json::to_string(&canonical).unwrap();
        assert!(!serialized.contains(worker.to_string_lossy().as_ref()));
        assert!(!serialized.contains(raw_stderr));

        if name == "panic" {
            first_nonzero = Some(canonical);
        }
    }

    let worker = temp.path().join("other-checkout-panic-worker.sh");
    write_worker(
        &worker,
        &rust_failure_worker("exit 101", "different-volatile-stderr"),
    );
    let repeated =
        scan_with_rust_worker(root.path(), &temp.path().join("panic-repeated.db"), &worker);
    assert_eq!(repeated.status.code(), Some(3));
    let repeated: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(
        first_nonzero.unwrap(),
        serde_json::json!({
            "coverage": repeated["coverage"],
            "diagnostics": repeated["diagnostics"],
        })
    );
}

#[cfg(unix)]
#[test]
fn strict_rust_hir_backend_failure_is_policy_failed_exit_one() {
    let root = rust_fixture_root(10);
    let temp = tempfile::tempdir().unwrap();
    let worker = temp.path().join("typed-backend-failure.sh");
    write_worker(&worker, &rust_typed_backend_failure_worker());
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_RUST_WORKER", &worker)
        .args([
            "--store",
            temp.path().join("strict.db").to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--strict",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "policy_failed");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "strict-policy"
                    && diagnostic["message"]
                        .as_str()
                        .is_some_and(|message| message.contains("rust_hir_backend_failure=true"))
            })
    );
}

#[cfg(unix)]
#[test]
fn unsafe_worker_is_a_security_exit() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let worker = temp.path().join("unsafe.sh");
    let body = [
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":true,"safe_mode":false"#,
            r#" "$root""#,
        ),
    ]
    .join("\n");
    write_worker(&worker, &body);
    Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_GO_WORKER", &worker)
        .args([
            "--store",
            temp.path().join("graph.db").to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .code(4)
        .stdout(predicate::str::contains("security_failed"));

    let worker = temp.path().join("unsafe-profile.sh");
    let unsafe_coverage = r#"{"profiles":1,"files_discovered":0,"files_analyzed":0,"files_skipped":0,"dependency_sites":0,"resolved":0,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,"project_code_executed":true,"completeness":[],"reasons":[]}"#;
    let body = [
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
        common_event(
            "profile_completed",
            3,
            &format!(r#", "profile_id":"go:test","coverage":{unsafe_coverage}"#),
            "",
        ),
    ]
    .join("\n");
    write_worker(&worker, &body);
    Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_GO_WORKER", &worker)
        .args([
            "--store",
            temp.path().join("profile.db").to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .code(4)
        .stdout(predicate::str::contains("security_failed"));
}

#[cfg(unix)]
#[test]
fn project_local_worker_override_is_rejected_before_execution() {
    let root = fixture_root();
    let worker = root.path().join("project-worker.sh");
    let marker = root.path().join("PROJECT_WORKER_EXECUTED");
    write_worker(&worker, "printf executed > PROJECT_WORKER_EXECUTED\nexit 0");
    let store = tempfile::tempdir().unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .env("DEPGRAPH_GO_WORKER", &worker)
        .args([
            "--store",
            store.path().join("graph.db").to_str().unwrap(),
            "scan",
            ".",
            "--json",
        ])
        .assert()
        .code(4)
        .stdout(predicate::str::contains("security_failed"));
    assert!(!marker.exists());
}

#[cfg(unix)]
#[test]
fn safe_scan_does_not_resolve_node_git_or_node_options_from_the_repository() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"safe-path-fixture","private":true}"#,
    )
    .unwrap();
    write_worker(&root.join("node"), "printf unsafe > NODE_EXECUTED\nexit 91");
    write_worker(&root.join("git"), "printf unsafe > GIT_EXECUTED\nexit 91");
    write_worker(
        &root.join("cargo"),
        "printf unsafe > CARGO_EXECUTED\nexit 91",
    );
    write_worker(
        &root.join("rustc"),
        "printf unsafe > RUSTC_EXECUTED\nexit 91",
    );
    write_worker(
        &root.join("rustc-wrapper"),
        "printf unsafe > RUSTC_WRAPPER_EXECUTED\nexit 91",
    );
    write_worker(
        &root.join("rustc-workspace-wrapper"),
        "printf unsafe > RUSTC_WORKSPACE_WRAPPER_EXECUTED\nexit 91",
    );
    fs::write(
        root.join("project-hook.cjs"),
        "require('node:fs').writeFileSync('NODE_OPTIONS_EXECUTED', 'unsafe')\n",
    )
    .unwrap();

    let worker = temp.path().join("web-worker.mjs");
    fs::write(
        &worker,
        r#"const args = process.argv.slice(2);
const root = args[args.indexOf("--root") + 1];
const scan = args[args.indexOf("--scan-id") + 1];
const common = {protocol_version:"1.0",scan_id:scan,adapter:"web",adapter_version:"0.1.0"};
const coverage = {profiles:1,files_discovered:0,files_analyzed:0,files_skipped:0,dependency_sites:0,resolved:0,candidates:0,external:0,unresolved:0,unsupported_syntax:0,project_code_executed:false,completeness:["syntax-complete"],reasons:[]};
const events = [
  {event:"scan_started",...common,seq:1,root,project_code_executed:false,safe_mode:true},
  {event:"profile_declared",...common,seq:2,profile:{id:"web:test",language:"web",features:[],environment:{},properties:{typescript_analysis_mode:"semantic-definition-graph",typescript_project_model_status:"ready",typescript_typechecker_status:"definition-graph-emitted",typescript_definition_graph_status:"ready",typescript_semantic_graph_emission:"definition-graph-v1",typescript_semantic_node_count:"0",typescript_semantic_relation_count:"0",typescript_semantic_issue_count:"0",typescript_release_gate:"release-gate-pending"}}},
  {event:"profile_completed",...common,seq:3,profile_id:"web:test",coverage},
  {event:"scan_completed",...common,seq:4,coverage}
];
for (const event of events) console.log(JSON.stringify(event));
"#,
    )
    .unwrap();
    let mut paths = vec![std::path::PathBuf::from(".")];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(paths).unwrap();
    let first_store = temp.path().join("web-before-pack.db");
    let first = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(&root)
        .env("PATH", &path)
        .env("NODE_OPTIONS", "--require ./project-hook.cjs")
        .env("RUSTC", root.join("rustc"))
        .env("RUSTC_WRAPPER", root.join("rustc-wrapper"))
        .env(
            "RUSTC_WORKSPACE_WRAPPER",
            root.join("rustc-workspace-wrapper"),
        )
        .env("DEPGRAPH_WEB_WORKER", &worker)
        .args([
            "--store",
            first_store.to_str().unwrap(),
            "scan",
            ".",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"completed\""))
        .get_output()
        .stdout
        .clone();

    let compiler_pack = root.join(".depgraph/compiler-pack");
    fs::create_dir_all(&compiler_pack).unwrap();
    fs::write(
        compiler_pack.join("manifest.json"),
        r#"{"schema_version":"hostile-safe-scan-canary"}"#,
    )
    .unwrap();
    for executable in ["cargo", "rustc", "rustc-wrapper", "rustc-workspace-wrapper"] {
        write_worker(
            &compiler_pack.join(executable),
            &format!("printf unsafe > {}_PACK_EXECUTED\nexit 91", executable),
        );
    }

    let second_store = temp.path().join("web-after-pack.db");
    let second = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(&root)
        .env("PATH", &path)
        .env("NODE_OPTIONS", "--require ./project-hook.cjs")
        .env("RUSTC", root.join("rustc"))
        .env("RUSTC_WRAPPER", root.join("rustc-wrapper"))
        .env(
            "RUSTC_WORKSPACE_WRAPPER",
            root.join("rustc-workspace-wrapper"),
        )
        .env("DEPGRAPH_WEB_WORKER", &worker)
        .args([
            "--store",
            second_store.to_str().unwrap(),
            "scan",
            ".",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"completed\""))
        .get_output()
        .stdout
        .clone();

    let cache_keys = |output: &[u8]| {
        serde_json::from_slice::<serde_json::Value>(output).unwrap()["cache_events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|event| event["cache_key"].as_str().map(ToOwned::to_owned))
            .collect::<Vec<_>>()
    };
    let first_cache_keys = cache_keys(&first);
    assert!(!first_cache_keys.is_empty());
    assert_eq!(first_cache_keys, cache_keys(&second));

    let export = |store: &std::path::Path| {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store.to_str().unwrap(),
                "export",
                "--format",
                "json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    };
    assert_eq!(export(&first_store), export(&second_store));
    assert!(!root.join("NODE_EXECUTED").exists());
    assert!(!root.join("GIT_EXECUTED").exists());
    assert!(!root.join("CARGO_EXECUTED").exists());
    assert!(!root.join("RUSTC_EXECUTED").exists());
    assert!(!root.join("RUSTC_WRAPPER_EXECUTED").exists());
    assert!(!root.join("RUSTC_WORKSPACE_WRAPPER_EXECUTED").exists());
    assert!(!root.join("NODE_OPTIONS_EXECUTED").exists());
    for executable in ["cargo", "rustc", "rustc-wrapper", "rustc-workspace-wrapper"] {
        assert!(!root.join(format!("{executable}_PACK_EXECUTED")).exists());
    }
}

#[cfg(unix)]
#[test]
fn worker_subprocess_path_does_not_resolve_repository_cargo() {
    let root = fixture_root();
    write_worker(
        &root.path().join("cargo"),
        "printf unsafe > CARGO_EXECUTED\nexit 91",
    );
    let temp = tempfile::tempdir().unwrap();
    let tool_dir = temp.path().join("tools");
    fs::create_dir(&tool_dir).unwrap();
    write_worker(
        &tool_dir.join("cargo"),
        "printf trusted > \"$0.executed\"\nprintf 'cargo 1.93.1\\n'",
    );
    // Keep the cache's Go identity stable across preflight and postflight;
    // this test exercises worker PATH isolation, not ambient toolchain setup.
    write_worker(
        &tool_dir.join("go"),
        "printf 'go version go1.26.1 linux/amd64\\n'",
    );
    let worker = temp.path().join("go-worker.sh");
    write_worker(
        &worker,
        &format!(
            "cargo --version >/dev/null\n{}",
            complete_worker("file:safe")
        ),
    );
    let mut paths = vec![std::path::PathBuf::from("."), tool_dir.clone()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(paths).unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .env("PATH", path)
        .env("DEPGRAPH_GO_WORKER", &worker)
        .args([
            "--store",
            temp.path().join("go.db").to_str().unwrap(),
            "scan",
            ".",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"completed\""));
    assert!(tool_dir.join("cargo.executed").exists());
    assert!(!root.path().join("CARGO_EXECUTED").exists());
}

#[test]
fn usage_and_invalid_config_are_exit_two() {
    Command::cargo_bin("depgraph")
        .unwrap()
        .arg("not-an-mvp-command")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("Usage:"));

    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(root.path().join(".depgraph.toml"), "schema_version = 99\n").unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            cache.path().join("graph.db").to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "unsupported config schema_version 99",
        ));

    fs::write(
        root.path().join(".depgraph.toml"),
        "schema_version = 1\n[scan]\nworker_timout_seconds = 5\n",
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            cache.path().join("graph-unknown.db").to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown field"));

    fs::write(
        root.path().join(".depgraph.toml"),
        "schema_version = 1\n[scan]\nworker_timeout_seconds = 0\n",
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            cache.path().join("graph-zero.db").to_str().unwrap(),
            "scan",
            root.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "worker_timeout_seconds must be at least 1",
        ));

    fs::write(
        root.path().join(".depgraph.toml"),
        "schema_version = 1\n[policy]\nschema_version = '2.0'\n",
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            cache
                .path()
                .join("graph-policy-version.db")
                .to_str()
                .unwrap(),
            "scan",
            root.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "unsupported policy schema_version 2.0",
        ));
}

#[test]
fn corrupt_store_is_an_operational_exit_three() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("corrupt.db");
    fs::write(&store, b"not a sqlite database").unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["--store", store.to_str().unwrap(), "doctor"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("error:"));
}

#[cfg(unix)]
#[test]
fn strict_unresolved_scan_is_exit_one_and_does_not_replace_success() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let worker = temp.path().join("unresolved.sh");
    write_worker(&worker, &unresolved_worker());

    let successful = scan_with_worker(root.path(), &store, &worker, false);
    assert_eq!(
        successful.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&successful.stdout),
        String::from_utf8_lossy(&successful.stderr)
    );
    let successful: serde_json::Value = serde_json::from_slice(&successful.stdout).unwrap();

    let strict = scan_with_worker(root.path(), &store, &worker, true);
    assert_eq!(
        strict.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&strict.stdout),
        String::from_utf8_lossy(&strict.stderr)
    );
    let strict: serde_json::Value = serde_json::from_slice(&strict.stdout).unwrap();
    assert_eq!(strict["status"], "policy_failed");
    assert_eq!(strict["coverage"]["unresolved"], 1);
    assert!(
        strict["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "strict-policy"
                    && diagnostic["message"]
                        .as_str()
                        .is_some_and(|message| message.contains("unresolved=1 (max 0)"))
            })
    );

    let latest = Command::cargo_bin("depgraph")
        .unwrap()
        .args(["--store", store.to_str().unwrap(), "doctor", "--json"])
        .output()
        .unwrap();
    assert!(latest.status.success());
    let latest: serde_json::Value = serde_json::from_slice(&latest.stdout).unwrap();
    assert_eq!(latest["latest_attempt"]["status"], "policy_failed");

    let default_export = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "export",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(default_export.status.success());
    assert_ne!(
        successful["scan_id"], strict["scan_id"],
        "the two attempts must have distinct identities"
    );
}

#[cfg(unix)]
#[test]
fn nonzero_worker_exit_is_exit_three_and_keeps_its_valid_prefix() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let worker = temp.path().join("crash.sh");
    let body = [
        PARSE_ARGS.to_owned(),
        common_event(
            "scan_started",
            1,
            r#", "root":"%s","project_code_executed":false,"safe_mode":true"#,
            r#" "$root""#,
        ),
        common_event(
            "profile_declared",
            2,
            r#", "profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}"#,
            "",
        ),
        common_event(
            "node_upsert",
            3,
            r#", "node":{"id":"file:before-crash","kind":"file","locator":"file://before-crash.go","properties":{}}"#,
            "",
        ),
        "printf 'worker exploded\\n' >&2".to_owned(),
        "exit 17".to_owned(),
    ]
    .join("\n");
    write_worker(&worker, &body);

    let failed = scan_with_worker(root.path(), &store, &worker, false);
    assert_eq!(failed.status.code(), Some(3));
    let failed: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(failed["status"], "partial");
    assert!(
        failed["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "worker-failure"
                    && diagnostic["message"]
                        .as_str()
                        .is_some_and(|message| message == "worker-failure:go:nonzero-exit")
            })
    );
    let failure_summary = failed["error"].as_str().unwrap();
    assert!(
        failure_summary.contains("worker exploded"),
        "the scan outcome must surface the worker failure detail: {failure_summary}"
    );

    let attempt_selector = format!("attempt:{}", failed["scan_id"].as_str().unwrap());
    let explicit = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "--scan-id",
            &attempt_selector,
            "export",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        explicit.status.success(),
        "{}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    assert!(
        String::from_utf8(explicit.stdout)
            .unwrap()
            .contains("file:before-crash")
    );
}

#[cfg(unix)]
#[test]
fn architecture_policy_violation_is_reported_end_to_end() {
    let root = fixture_root();
    fs::write(
        root.path().join(".depgraph.toml"),
        r#"
schema_version = 1

[policy]
schema_version = "1.0"

[[policy.rules]]
id = "no-root-to-shared"
kind = "forbidden_dependency"
severity = "error"
source = { kind = "file", field = "path", match = "exact", value = "go.mod", cardinality = "one", exclude = [], scope = { paths = [], packages = [] } }
target = { kind = "file", field = "path", match = "glob", value = "src/**", cardinality = "many", exclude = [], scope = { paths = [], packages = [] } }
profiles = { include = [{ match = "exact", value = "go:test" }], exclude = [] }
condition = { op = "all", conditions = [] }
precisions = ["exact"]
resolution_statuses = ["resolved"]
evidence = { kinds = ["source"], minimum_spans = 1, primary_only = true }
"#,
    )
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let worker = temp.path().join("graph.sh");
    write_worker(&worker, &graph_worker(false));

    let output = scan_with_worker(root.path(), &store, &worker, false);

    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "policy_failed");
    assert_eq!(report["exit_code"], 1);
    assert_eq!(report["policy"]["summary"]["errors"], 2);
    assert_eq!(
        report["policy"]["violations"][0]["rule_id"],
        "no-root-to-shared"
    );
    assert_eq!(
        report["policy"]["violations"][0]["dependency_path"][0]["source_id"],
        "file:source"
    );
    assert_eq!(
        report["policy"]["violations"][0]["evidence"][0]["path"],
        "go.mod"
    );
    let store = depgraph_store::Store::open(&store).unwrap();
    assert!(store.current_snapshot_id().unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn ambiguous_bare_selector_lists_candidates_and_explicit_selector_works() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let worker = temp.path().join("graph.sh");
    write_worker(&worker, &graph_worker(false));
    let scan = scan_with_worker(root.path(), &store, &worker, false);
    assert_eq!(
        scan.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&scan.stdout),
        String::from_utf8_lossy(&scan.stderr)
    );

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "deps",
            "shared",
            "--json",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("is ambiguous"))
        .stderr(predicate::str::contains("file://src/shared-one.go"))
        .stderr(predicate::str::contains("file://src/shared-two.go"))
        .stderr(predicate::function(|stderr: &str| {
            stderr.matches("is ambiguous").count() == 1
        }));

    let explicit = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "deps",
            "path:src/shared-one.go",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(explicit.status.success());
    let explicit: serde_json::Value = serde_json::from_slice(&explicit.stdout).unwrap();
    assert_eq!(explicit["data"]["root"]["id"], "file:one");

    let no_path = Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "why",
            "path:src/shared-one.go",
            "path:src/shared-two.go",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(no_path.status.code(), Some(0));
    let no_path: serde_json::Value = serde_json::from_slice(&no_path.stdout).unwrap();
    assert_eq!(no_path["data"]["path_found"], false);
    assert_eq!(no_path["data"]["steps"], serde_json::json!([]));

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "why",
            "path:src/shared-one.go",
            "path:src/shared-two.go",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "no dependency path exists from file://src/shared-one.go to file://src/shared-two.go",
        ));

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "why",
            "path:missing.go",
            "path:src/shared-two.go",
            "--json",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("did not match any node"))
        .stderr(predicate::function(|stderr: &str| {
            stderr.matches("did not match any node").count() == 1
        }));
}

#[cfg(unix)]
#[test]
fn semantic_selectors_cycles_and_query_evidence_are_exposed() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let worker = temp.path().join("semantic-graph.sh");
    let fixture = semantic_graph_worker();
    write_worker(&worker, &fixture.worker);

    let contract_output = std::process::Command::new(&worker)
        .args([
            "--root",
            root.path().to_str().unwrap(),
            "--scan-id",
            "semantic-contract-check",
        ])
        .output()
        .unwrap();
    assert!(
        contract_output.status.success(),
        "semantic fixture worker failed: {}",
        String::from_utf8_lossy(&contract_output.stderr)
    );
    depgraph_protocol::validate_safe_semantic_ndjson(std::io::Cursor::new(&contract_output.stdout))
        .expect("CLI semantic fixture must satisfy the strict semantic contract");

    let scan = scan_with_worker(root.path(), &store, &worker, false);
    assert_eq!(
        scan.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&scan.stdout),
        String::from_utf8_lossy(&scan.stderr)
    );

    let query = |arguments: &[&str]| {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .args(["--store", store.to_str().unwrap()])
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "args={arguments:?}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };

    let symbol = query(&["deps", "symbol:OnlySymbol", "--all", "--json"]);
    let symbol: serde_json::Value = serde_json::from_slice(&symbol.stdout).unwrap();
    assert_eq!(symbol["data"]["root"]["id"], fixture.only_symbol_id);
    assert_eq!(symbol["data"]["root"]["kind"], "symbol");

    let r#type = query(&["deps", "type:Shared", "--all", "--json"]);
    let r#type: serde_json::Value = serde_json::from_slice(&r#type.stdout).unwrap();
    assert_eq!(r#type["data"]["root"]["id"], fixture.shared_type_id);
    assert_eq!(r#type["data"]["root"]["kind"], "type");

    for (selector, excluded_id) in [
        ("symbol:OnlyType", fixture.only_type_id.as_str()),
        ("type:OnlySymbol", fixture.only_symbol_id.as_str()),
    ] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store.to_str().unwrap(),
                "deps",
                selector,
                "--json",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("did not match any node"))
            .stderr(predicate::str::contains(excluded_id).not());
    }

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "--store",
            store.to_str().unwrap(),
            "deps",
            "symbol:Shared",
            "--json",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("is ambiguous"))
        .stderr(predicate::str::contains(format!(
            "go://example.test/fixture.Alpha (symbol, id:{})",
            fixture.alpha_id
        )))
        .stderr(predicate::str::contains(format!(
            "go://example.test/fixture.Beta (symbol, id:{})",
            fixture.beta_id
        )))
        .stderr(predicate::str::contains(format!("id:{}", fixture.shared_type_id)).not());

    let alpha_selector = format!("id:{}", fixture.alpha_id);
    let beta_selector = format!("id:{}", fixture.beta_id);
    let deps = query(&["deps", &alpha_selector, "--all", "--json"]);
    let deps: serde_json::Value = serde_json::from_slice(&deps.stdout).unwrap();
    assert_eq!(deps["data"]["root"]["id"], fixture.alpha_id);
    assert_eq!(deps["data"]["edges"][0]["id"], fixture.alpha_beta_edge_id);
    assert_eq!(
        deps["data"]["steps"][0]["edge"]["id"],
        fixture.alpha_beta_edge_id
    );
    assert_eq!(deps["data"]["steps"][0]["evidence"][0]["kind"], "semantic");
    assert_eq!(
        deps["data"]["steps"][0]["evidence"][0]["properties"]["relation"],
        "calls"
    );

    let dependents = query(&["dependents", &beta_selector, "--all", "--json"]);
    let dependents: serde_json::Value = serde_json::from_slice(&dependents.stdout).unwrap();
    assert_eq!(
        dependents["data"]["steps"][0]["evidence"][0]["kind"],
        "semantic"
    );

    let why = query(&["why", &alpha_selector, &beta_selector, "--json"]);
    let why: serde_json::Value = serde_json::from_slice(&why.stdout).unwrap();
    assert_eq!(why["data"]["steps"][0]["edge"]["phase"], "semantic");
    assert_eq!(why["data"]["steps"][0]["evidence"][0]["kind"], "semantic");

    let legacy_export_path = root.path().join("semantic-evidence-export.json");
    query(&[
        "export",
        "--format",
        "json",
        "--output",
        "semantic-evidence-export.json",
    ]);
    let exported: serde_json::Value =
        serde_json::from_slice(&fs::read(&legacy_export_path).unwrap()).unwrap();
    let semantic_edges = exported["graph"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["phase"] == "semantic" && edge["kind"] == "calls")
        .collect::<Vec<_>>();
    assert_eq!(semantic_edges.len(), 2);
    assert!(
        exported["graph"]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|evidence| {
                evidence["owner_type"] == "edge"
                    && evidence["owner_id"] == fixture.alpha_beta_edge_id
                    && evidence["kind"] == "semantic"
                    && evidence["extractor"] == "go-types"
            })
    );

    for arguments in [
        vec!["deps", alpha_selector.as_str()],
        vec!["dependents", beta_selector.as_str()],
        vec!["why", alpha_selector.as_str(), beta_selector.as_str()],
    ] {
        let output = query(&arguments);
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout
                .contains("evidence semantic main.go:10:2-10:18 via go-types@1.0 (resolved calls)")
        );
        if arguments[0] == "why" {
            assert!(stdout.starts_with("go://example.test/fixture.Alpha\n"));
            assert!(stdout.contains(&format!(
                "  --calls [semantic; resolved; exact; go:test]--> {} (Shared)\n",
                fixture.beta_id
            )));
            assert!(stdout.contains("      condition: true"));
        } else {
            // Edge lines name each symbol by its display name next to its ID.
            assert!(stdout.contains(&format!(
                "{} (Shared) --calls [semantic; resolved; exact; go:test]--> {} (Shared)\n",
                fixture.alpha_id, fixture.beta_id
            )));
            assert!(stdout.contains("    condition: true"));
        }
    }

    let cycles = query(&["cycles", "--level", "symbol", "--json"]);
    let repeated_cycles = query(&["cycles", "--level", "symbol", "--json"]);
    assert_eq!(cycles.stdout, repeated_cycles.stdout);
    let cycles: serde_json::Value = serde_json::from_slice(&cycles.stdout).unwrap();
    let (first, second) = if fixture.alpha_id < fixture.beta_id {
        (&fixture.alpha_id, &fixture.beta_id)
    } else {
        (&fixture.beta_id, &fixture.alpha_id)
    };
    assert_eq!(
        cycles["data"],
        serde_json::json!([{
            "level": "symbol",
            "node_ids": [first, second, first]
        }])
    );
    let type_cycles = query(&[
        "cycles",
        "--level",
        "type",
        "--max-traversal",
        "100",
        "--json",
    ]);
    let type_cycles: serde_json::Value = serde_json::from_slice(&type_cycles.stdout).unwrap();
    assert!(type_cycles["data"].is_array());
}

#[cfg(unix)]
#[test]
fn query_commands_report_traversal_evidence_cycles_doctor_and_unresolved_sites() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let graph = temp.path().join("graph.sh");
    write_worker(&graph, &graph_worker(false));
    let scan = scan_with_worker(root.path(), &store, &graph, false);
    assert_eq!(scan.status.code(), Some(0));

    let query = |arguments: &[&str]| {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .args(["--store", store.to_str().unwrap()])
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "args={arguments:?}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };

    let deps = query(&["deps", "path:go.mod", "--json"]);
    assert_eq!(deps["items"].as_array().unwrap().len(), 2);
    assert!(deps["complete"].as_bool().unwrap());
    let first_page = query(&[
        "deps",
        "path:go.mod",
        "--transitive",
        "--max-items",
        "1",
        "--max-bytes",
        "4096",
        "--json",
    ]);
    let repeated_first_page = query(&[
        "deps",
        "path:go.mod",
        "--transitive",
        "--max-items",
        "1",
        "--max-bytes",
        "4096",
        "--json",
    ]);
    assert_eq!(first_page, repeated_first_page);
    let snapshot_id = first_page["snapshot_id"].as_str().unwrap();
    assert!(snapshot_id.starts_with("snapshot:sha256:"));
    assert_eq!(first_page["complete"], false);
    assert_eq!(first_page["returned_items"], 1);
    assert!(first_page["serialized_output_bytes"].as_u64().unwrap() <= 4096);
    assert_eq!(
        first_page["diagnostics"][0]["code"],
        "QUERY_OUTPUT_TRUNCATED"
    );
    let cursor = first_page["next_cursor"].as_str().unwrap();
    let second_page = query(&[
        "deps",
        "path:go.mod",
        "--transitive",
        "--max-items",
        "1",
        "--max-bytes",
        "4096",
        "--cursor",
        cursor,
        "--json",
    ]);
    assert_eq!(second_page["snapshot_id"], snapshot_id);
    assert_eq!(second_page["complete"], true);
    assert_eq!(second_page["returned_items"], 1);
    assert!(second_page["next_cursor"].is_null());
    let mut paged_edge_ids = [
        first_page["items"][0]["step"]["edge"]["id"]
            .as_str()
            .unwrap(),
        second_page["items"][0]["step"]["edge"]["id"]
            .as_str()
            .unwrap(),
    ];
    paged_edge_ids.sort_unstable();
    let full = query(&["deps", "path:go.mod", "--transitive", "--all", "--json"]);
    let mut full_edge_ids = full["data"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    full_edge_ids.sort_unstable();
    assert_eq!(paged_edge_ids.as_slice(), full_edge_ids.as_slice());

    let traversal_limited = Command::cargo_bin("depgraph")
        .unwrap()
        .args(["--store", store.to_str().unwrap()])
        .args([
            "deps",
            "path:go.mod",
            "--transitive",
            "--max-traversal",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!traversal_limited.status.success());
    assert!(
        traversal_limited.stdout.is_empty(),
        "resource exhaustion must not return a partial JSON payload"
    );
    assert!(
        String::from_utf8_lossy(&traversal_limited.stderr)
            .contains("request exhausted a service resource limit")
    );
    let human_page = Command::cargo_bin("depgraph")
        .unwrap()
        .args(["--store", store.to_str().unwrap()])
        .args(["deps", "path:go.mod", "--transitive", "--max-items", "1"])
        .output()
        .unwrap();
    assert!(human_page.status.success());
    let human_page = String::from_utf8(human_page.stdout).unwrap();
    assert!(human_page.contains("complete=false"));
    assert!(human_page.contains("summary status:"));
    assert!(human_page.contains("next cursor:"));

    let dependents = query(&["dependents", "path:src/shared-one.go", "--json"]);
    assert_eq!(
        dependents["items"][0]["source"]["id"],
        serde_json::Value::String("file:source".to_owned())
    );
    let why = query(&["why", "path:go.mod", "path:src/shared-one.go", "--json"]);
    assert_eq!(why["data"]["steps"].as_array().unwrap().len(), 1);
    assert_eq!(
        why["data"]["steps"][0]["evidence"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let cycles = query(&["cycles", "--level", "file", "--json"]);
    assert!(cycles["data"].as_array().unwrap().is_empty());
    let doctor = query(&["doctor", "--json"]);
    assert_eq!(doctor["protocol_version"], "1.0");
    assert_eq!(doctor["report_kind"], "summary");
    assert_eq!(doctor["latest_attempt"]["status"], "completed");
    assert_eq!(doctor["latest_attempt"]["profile_count"], 1);
    assert_eq!(doctor["detail_command"], "depgraph doctor --details");
    assert_eq!(doctor["compiler_pack"]["status"], "unconfigured");
    assert!(doctor["compiler_pack"]["host_target"].is_string());
    assert_eq!(
        doctor["compiler_pack"]["fallback_policy"],
        "unsupported-no-fallback"
    );
    assert!(
        doctor["compiler_pack"]["remediation"]
            .as_str()
            .unwrap()
            .contains("requirement")
    );
    assert_eq!(doctor["diagnostic_root_source"], "latest-attempt");
    assert!(doctor.get("diagnostic_root").is_none());
    let doctor_from_scan_root = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store.to_str().unwrap()])
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doctor_from_scan_root.status.success());
    let doctor_from_scan_root: serde_json::Value =
        serde_json::from_slice(&doctor_from_scan_root.stdout).unwrap();
    assert_eq!(
        doctor["diagnostic_root_source"],
        doctor_from_scan_root["diagnostic_root_source"]
    );
    assert_eq!(doctor["workers"], doctor_from_scan_root["workers"]);

    let missing_requirement = root.path().join("missing-compiler-pack-requirement.json");
    let missing_pack = query(&[
        "doctor",
        "--compiler-pack-requirement",
        missing_requirement.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(missing_pack["compiler_pack"]["status"], "unavailable");
    assert!(
        missing_pack["compiler_pack"]["diagnostic"]
            .as_str()
            .unwrap()
            .contains("requirement")
    );

    let repository_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let explicit_source_root = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store.to_str().unwrap()])
        .args([
            "doctor",
            "--root",
            repository_root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(explicit_source_root.status.success());
    let explicit_source_root: serde_json::Value =
        serde_json::from_slice(&explicit_source_root.stdout).unwrap();
    assert_eq!(explicit_source_root["diagnostic_root_source"], "explicit");
    assert!(explicit_source_root.get("diagnostic_root").is_none());
    for worker in explicit_source_root["workers"].as_array().unwrap() {
        assert!(worker.get("command").is_none());
        assert!(worker.get("root_launch_error").is_none());
        assert!(worker.get("error").is_none());
    }
    let details = query(&["doctor", "--details", "--json"]);
    assert!(details["latest_attempt"]["profiles"].is_array());

    let unresolved_worker_path = temp.path().join("unresolved.sh");
    write_worker(&unresolved_worker_path, &unresolved_worker());
    let unresolved_scan = scan_with_worker(root.path(), &store, &unresolved_worker_path, false);
    assert_eq!(unresolved_scan.status.code(), Some(0));
    let unresolved = query(&["unresolved", "--json"]);
    assert_eq!(unresolved["items"].as_array().unwrap().len(), 1);
    assert_eq!(unresolved["items"][0]["site"]["id"], "site:missing");
    assert_eq!(
        unresolved["items"][0]["evidence"].as_array().unwrap().len(),
        1
    );
    let filtered = query(&[
        "unresolved",
        "--kind",
        "missing-kind",
        "--kind",
        "import",
        "--max-traversal",
        "100",
        "--all",
        "--json",
    ]);
    assert_eq!(filtered["data"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["data"][0]["site"]["kind"], "import");
}

#[cfg(unix)]
#[test]
fn dependency_and_path_cli_reject_traversal_above_the_shared_maximum() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let graph = temp.path().join("graph.sh");
    write_worker(&graph, &graph_worker(false));
    let scan = scan_with_worker(root.path(), &store, &graph, false);
    assert_eq!(scan.status.code(), Some(0));
    let over_maximum = (depgraph_core::MAX_INTERACTIVE_QUERY_TRAVERSAL + 1).to_string();

    for arguments in [
        vec![
            "deps",
            "path:go.mod",
            "--max-traversal",
            over_maximum.as_str(),
            "--json",
        ],
        vec![
            "why",
            "path:go.mod",
            "path:src/shared-one.go",
            "--max-traversal",
            over_maximum.as_str(),
            "--json",
        ],
        vec![
            "cycles",
            "--level",
            "type",
            "--max-traversal",
            over_maximum.as_str(),
            "--json",
        ],
        vec![
            "unresolved",
            "--kind",
            "import",
            "--max-traversal",
            over_maximum.as_str(),
            "--json",
        ],
    ] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args(["--store", store.to_str().unwrap()])
            .args(arguments)
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "invalid service input: max_traversal must be in 1..=1000000",
            ));
    }
}

#[cfg(unix)]
#[test]
fn exports_are_byte_identical_across_scan_ids_and_event_order() {
    let root = fixture_root();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("graph.db");
    let forward_worker = temp.path().join("forward.sh");
    let reverse_worker = temp.path().join("reverse.sh");
    write_worker(&forward_worker, &graph_worker(false));
    write_worker(&reverse_worker, &graph_worker(true));

    let forward = scan_with_worker(root.path(), &store, &forward_worker, false);
    assert_eq!(forward.status.code(), Some(0));
    let forward: serde_json::Value = serde_json::from_slice(&forward.stdout).unwrap();
    let reverse = scan_with_worker(root.path(), &store, &reverse_worker, false);
    assert_eq!(
        reverse.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&reverse.stdout),
        String::from_utf8_lossy(&reverse.stderr)
    );
    let reverse: serde_json::Value = serde_json::from_slice(&reverse.stdout).unwrap();

    for format in ["json", "dot", "mermaid", "graphml"] {
        let first = Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store.to_str().unwrap(),
                "--scan-id",
                forward["scan_id"].as_str().unwrap(),
                "export",
                "--format",
                format,
            ])
            .output()
            .unwrap();
        let second = Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "--store",
                store.to_str().unwrap(),
                "--scan-id",
                reverse["scan_id"].as_str().unwrap(),
                "export",
                "--format",
                format,
            ])
            .output()
            .unwrap();
        assert!(first.status.success());
        assert!(second.status.success());
        assert_eq!(
            first.stdout, second.stdout,
            "{format} export was not stable"
        );
    }

    let graphml_path = temp.path().join("graph.graphml");
    let graphml_file = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(temp.path())
        .args([
            "--store",
            store.to_str().unwrap(),
            "--scan-id",
            forward["scan_id"].as_str().unwrap(),
            "export",
            "--format",
            "graphml",
            "--output",
            "graph.graphml",
        ])
        .output()
        .unwrap();
    assert!(graphml_file.status.success());
    assert!(graphml_file.stdout.is_empty());
    let graphml = std::fs::read_to_string(graphml_path).unwrap();
    assert!(graphml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
    assert!(
        graphml.contains("attr.name=\"depgraph.edge.condition\""),
        "{graphml}"
    );
}

fn write_profile_plan_fixture(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"profile-plan-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
}

#[test]
fn profiles_plan_is_read_only_explainable_and_checkout_independent() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    write_profile_plan_fixture(first.path());
    write_profile_plan_fixture(second.path());
    for root in [first.path(), second.path()] {
        fs::write(
            root.join("build.rs"),
            "fn main() { std::fs::write(\"project-code-ran\", \"bad\").unwrap(); }\n",
        )
        .unwrap();
    }

    let run = |root: &Path, json: bool| {
        let mut command = Command::cargo_bin("depgraph").unwrap();
        command.args(["profiles", "plan", root.to_str().unwrap()]);
        if json {
            command.arg("--json");
        }
        command.output().unwrap()
    };
    let first_json = run(first.path(), true);
    let second_json = run(second.path(), true);
    assert!(
        first_json.status.success(),
        "{}",
        String::from_utf8_lossy(&first_json.stderr)
    );
    assert!(second_json.status.success());
    assert_eq!(first_json.stdout, second_json.stdout);
    let preview: serde_json::Value = serde_json::from_slice(&first_json.stdout).unwrap();
    assert_eq!(preview["plan"]["selection_mode"], "automatic");
    assert_eq!(
        preview["plan"]["input"]["language_families"],
        json!(["rust"])
    );
    assert_eq!(preview["plan"]["summary"]["selected_profile_count"], 1);
    assert_eq!(preview["config_migration"]["status"], "default_equivalent");
    assert!(!first.path().join(".depgraph").exists());
    assert!(!first.path().join("project-code-ran").exists());
    assert!(!second.path().join("project-code-ran").exists());

    let human = run(first.path(), false);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("profiles: 1 selected / 1 eligible"));
    assert!(human.contains("candidate profile:sha256:"));
    assert!(human.contains("selected profile:sha256:"));
    assert!(human.contains("config migration:"));
}

#[test]
fn profiles_plan_enforces_budget_and_explicit_all_or_error_boundaries() {
    let root = tempfile::tempdir().unwrap();
    write_profile_plan_fixture(root.path());
    let root_path = root.path().to_str().unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["profiles", "plan", root_path, "--profile-budget", "0"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("profile-budget must be 1..=32"));

    let automatic = Command::cargo_bin("depgraph")
        .unwrap()
        .args(["profiles", "plan", root_path, "--json"])
        .output()
        .unwrap();
    assert!(automatic.status.success());
    let automatic: serde_json::Value = serde_json::from_slice(&automatic.stdout).unwrap();
    let axes = automatic["plan"]["profiles"][0]["axes"].clone();
    let mut unsupported_axes = axes.clone();
    unsupported_axes["target"] = json!("unsupported-target");
    let unsupported = root.path().join("unsupported-profiles.json");
    fs::write(
        &unsupported,
        serde_json::to_vec(&json!({
            "contract_version": "default-profile-selection-v1",
            "profiles": [unsupported_axes]
        }))
        .unwrap(),
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "profiles",
            "plan",
            root_path,
            "--profiles-file",
            unsupported.to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unavailable Rust target"));

    let explicit_value = json!({
        "contract_version": "default-profile-selection-v1",
        "profiles": [axes]
    });
    let first_file = root.path().join("profiles-a.json");
    let second_file = root.path().join("profiles-b.json");
    fs::write(
        &first_file,
        serde_json::to_vec_pretty(&explicit_value).unwrap(),
    )
    .unwrap();
    fs::write(&second_file, serde_json::to_vec(&explicit_value).unwrap()).unwrap();

    let run_explicit = |path: &Path| {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "profiles",
                "plan",
                root_path,
                "--profiles-file",
                path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap()
    };
    let first = run_explicit(&first_file);
    let second = run_explicit(&second_file);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);
    let explicit: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(explicit["plan"]["selection_mode"], "explicit");
    assert_eq!(explicit["plan"]["summary"]["selected_profile_count"], 1);
    assert_eq!(explicit["plan"]["summary"]["omitted_profile_count"], 0);
    assert!(explicit["plan"]["discovery"].as_array().unwrap().is_empty());

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "profiles",
            "plan",
            root_path,
            "--profile-budget",
            "2",
            "--profiles-file",
            first_file.to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be used with"));

    let secret = "fixture-do-not-echo";
    let invalid = root.path().join("invalid-profiles.json");
    fs::write(
        &invalid,
        format!(
            r#"{{"contract_version":"default-profile-selection-v1","profiles":[],"api_token":"{secret}"}}"#
        ),
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "profiles",
            "plan",
            root_path,
            "--profiles-file",
            invalid.to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("forbidden secret-bearing field"))
        .stderr(predicate::str::contains(secret).not());
}

#[cfg(unix)]
#[test]
fn profiles_plan_rejects_symlinked_explicit_files_as_security_errors() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    write_profile_plan_fixture(root.path());
    let link = root.path().join("profiles.json");
    symlink(outside.path(), &link).unwrap();

    Command::cargo_bin("depgraph")
        .unwrap()
        .args([
            "profiles",
            "plan",
            root.path().to_str().unwrap(),
            "--profiles-file",
            link.to_str().unwrap(),
        ])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("unsafe explicit profiles file"));
}

#[test]
fn profiles_plan_rejects_outside_and_traversing_files_without_disclosure() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    write_profile_plan_fixture(root.path());
    let secret = "outside-profile-secret";
    fs::write(outside.path(), secret).unwrap();

    for supplied in [
        outside.path().to_path_buf(),
        root.path().join("../outside-profile-secret.json"),
    ] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .args([
                "profiles",
                "plan",
                root.path().to_str().unwrap(),
                "--profiles-file",
                supplied.to_str().unwrap(),
            ])
            .assert()
            .code(4)
            .stderr(predicate::str::contains("unsafe explicit profiles file"))
            .stderr(predicate::str::contains(secret).not());
    }
    assert!(!root.path().join(".depgraph").exists());
}

#[test]
fn mcp_setup_rejects_a_non_repository_before_network_or_state_changes() {
    let root = tempfile::tempdir().unwrap();
    let default_store = depgraph_core::default_store_path(root.path()).unwrap();

    for host in ["codex", "claude", "cursor", "grok", "antigravity", "agy"] {
        for scope in ["project", "user"] {
            Command::cargo_bin("depgraph")
                .unwrap()
                .env("PATH", "")
                .args([
                    "mcp",
                    "setup",
                    "--host",
                    host,
                    "--scope",
                    scope,
                    "--root",
                    root.path().to_str().unwrap(),
                ])
                .assert()
                .code(4)
                .stderr(predicate::str::contains(
                    "requires a directory inside a Git repository",
                ));
        }
    }

    assert!(!root.path().join(".codex").exists());
    assert!(!root.path().join(".mcp.json").exists());
    assert!(!root.path().join(".cursor").exists());
    assert!(!root.path().join(".grok").exists());
    assert!(!root.path().join(".agents").exists());
    assert!(!default_store.exists());
}

/// A Git-marked repository, a private HOME/Store, and a PATH that holds only a
/// fake `node` reporting `node_version` (no curl), so `mcp setup` cannot reach
/// the network whichever check stops it.
#[cfg(unix)]
struct McpSetupNodeFixture {
    root: tempfile::TempDir,
    home: tempfile::TempDir,
    bin: tempfile::TempDir,
}

#[cfg(unix)]
impl McpSetupNodeFixture {
    fn new(with_package_json: bool, node_version: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".git")).unwrap();
        fs::write(root.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.path().join("Cargo.toml"), "[workspace]\n").unwrap();
        if with_package_json {
            fs::write(root.path().join("package.json"), "{}\n").unwrap();
        }
        let home = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let node = bin.path().join("node");
        fs::write(&node, format!("#!/bin/sh\necho {node_version}\n")).unwrap();
        fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
        Self { root, home, bin }
    }

    fn setup(&self) -> assert_cmd::assert::Assert {
        let store = self.home.path().join("store.sqlite");
        Command::cargo_bin("depgraph")
            .unwrap()
            .env("PATH", self.bin.path())
            .env("HOME", self.home.path())
            .args([
                "--store",
                store.to_str().unwrap(),
                "mcp",
                "setup",
                "--host",
                "claude",
                "--root",
                self.root.path().to_str().unwrap(),
            ])
            .assert()
    }
}

#[cfg(unix)]
#[test]
fn mcp_setup_rejects_an_old_node_before_downloading_or_scanning() {
    let fixture = McpSetupNodeFixture::new(true, "v22.23.2");
    fixture
        .setup()
        .code(3)
        .stderr(predicate::str::contains(
            "MCP setup cannot create a safe snapshot",
        ))
        .stderr(predicate::str::contains(
            "Node.js runtime 22.23.2 does not satisfy Node.js >=24.0.0",
        ))
        .stderr(predicate::str::contains("mise use node@24"))
        .stderr(predicate::str::contains("curl").not())
        .stderr(predicate::str::contains("creating a safe snapshot").not());
    assert!(!fixture.root.path().join(".mcp.json").exists());
}

#[cfg(unix)]
#[test]
fn mcp_setup_does_not_require_node_without_package_json() {
    let fixture = McpSetupNodeFixture::new(false, "v22.23.2");
    fixture
        .setup()
        .code(3)
        .stderr(predicate::str::contains("Node.js").not())
        .stderr(predicate::str::contains("curl"));
}

#[cfg(unix)]
#[test]
fn mcp_setup_accepts_a_satisfying_node_and_continues() {
    let fixture = McpSetupNodeFixture::new(true, "v24.1.0");
    fixture
        .setup()
        .code(3)
        .stderr(predicate::str::contains(
            "TypeScript/JavaScript analysis will use Node.js v24.1.0",
        ))
        .stderr(predicate::str::contains("does not satisfy").not())
        .stderr(predicate::str::contains("curl"));
}

fn seed_issue_423_health_store(
    store_path: &Path,
    root: &Path,
    scan_id: &str,
    revision: &str,
    add_blast_edge: bool,
) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision(scan_id, root, false, Some(revision))
        .unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 0,
        "resolved": 0,
        "candidates": 0,
        "external": 0,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["semantic-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "health-fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };
    let mut started = common("scan_started", 1);
    started["root"] = json!(root);
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();
    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "fixture:rust",
        "language": "rust",
        "features": [],
        "environment": {},
        "properties": {}
    });
    store.ingest_event(&profile).unwrap();
    for (seq, (id, path)) in [
        ("file:src/unused.rs", "src/unused.rs"),
        ("file:src/used.rs", "src/used.rs"),
        ("file:src/lib.rs", "src/lib.rs"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut node = common("node_upsert", seq as u64 + 3);
        node["node"] = json!({
            "id": id,
            "kind": "file",
            "locator": format!("repo://{path}"),
            "display_name": path,
            "properties": {"path": path, "language": "rust"}
        });
        store.ingest_event(&node).unwrap();
    }
    let mut edge = common("edge_upsert", 6);
    edge["edge"] = json!({
        "id": "edge:lib-used",
        "source": "file:src/lib.rs",
        "target": "file:src/used.rs",
        "kind": "imports",
        "phase": "source",
        "environment": "host",
        "profile_id": "fixture:rust",
        "resolution_status": "resolved",
        "precision": "exact",
        "condition": {"op": "all", "conditions": []},
        "generated": false
    });
    store.ingest_event(&edge).unwrap();
    let mut next_seq = 7_u64;
    if add_blast_edge {
        let mut changed_edge = common("edge_upsert", next_seq);
        changed_edge["edge"] = json!({
            "id": "edge:used-unused",
            "source": "file:src/used.rs",
            "target": "file:src/unused.rs",
            "kind": "imports",
            "phase": "source",
            "environment": "host",
            "profile_id": "fixture:rust",
            "resolution_status": "resolved",
            "precision": "exact",
            "condition": {"op": "all", "conditions": []},
            "generated": false
        });
        store.ingest_event(&changed_edge).unwrap();
        next_seq += 1;
    }
    let mut profile_completed = common("profile_completed", next_seq);
    profile_completed["profile_id"] = json!("fixture:rust");
    profile_completed["coverage"] = coverage.clone();
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = common("scan_completed", next_seq + 1);
    completed["coverage"] = coverage;
    store.ingest_event(&completed).unwrap();
    store.finish_scan(scan_id, "completed", None, true).unwrap();
}

fn issue_423_health_repo() -> (
    tempfile::TempDir,
    tempfile::TempDir,
    std::path::PathBuf,
    String,
) {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    fs::create_dir_all(root.path().join("src")).unwrap();
    run_git(root.path(), &["init"]);
    run_git(root.path(), &["config", "user.name", "health"]);
    run_git(
        root.path(),
        &["config", "user.email", "health@example.test"],
    );
    fs::write(root.path().join("src/unused.rs"), "pub fn unused() {}\n").unwrap();
    fs::write(root.path().join("src/used.rs"), "pub fn used() {}\n").unwrap();
    fs::write(root.path().join("src/lib.rs"), "mod used;\n").unwrap();
    run_git(root.path(), &["add", "."]);
    run_git(root.path(), &["commit", "-m", "seed"]);
    let revision = run_git(root.path(), &["rev-parse", "HEAD"]);
    seed_issue_423_health_store(&store_path, root.path(), "health-scan", &revision, false);
    (root, cache, store_path, revision)
}

#[test]
fn health_finding_pages_follow_their_cursor_to_the_last_finding() {
    let (root, _cache, store_path, _revision) = issue_423_health_repo();
    let run = |command: &[&str], options: &[&str]| -> serde_json::Value {
        let assert = Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .arg("--store")
            .arg(&store_path)
            .args(command)
            .args(["--kind", "unused-file", "--json"])
            .args(options)
            .assert()
            .code(0);
        serde_json::from_slice(&assert.get_output().stdout).unwrap()
    };
    for command in [&["health", "list"][..], &["cleanup"][..]] {
        let full = run(command, &["--all"]);
        let expected = full["data"]["findings"].as_array().unwrap();
        assert!(expected.len() >= 2, "{command:?}: {expected:?}");

        let mut paged = Vec::new();
        let mut cursor = None::<String>;
        for _ in 0..expected.len() {
            let mut options = vec!["--max-items", "1"];
            if let Some(cursor) = &cursor {
                options.extend(["--cursor", cursor]);
            }
            let page = run(command, &options);
            paged.extend(page["items"].as_array().unwrap().iter().cloned());
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }
        assert_eq!(cursor, None, "{command:?}");
        assert_eq!(&paged, expected, "{command:?}");
    }
}

#[test]
fn issue_423_health_cli_help_json_paging_and_baseline_transitions() {
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["health", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("confirmed"))
        .stdout(predicate::str::contains("probable"))
        .stdout(predicate::str::contains("indeterminate"))
        .stdout(predicate::str::contains("do not include audit or hotspot"));
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["cleanup", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("new / changed / regressed"));
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["audit", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("missing-base-snapshot"));
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["hotspots", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("basis-point"));

    let (root, _cache, store_path, _revision) = issue_423_health_repo();
    let store = store_path.to_str().unwrap();
    let summary = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store, "health", "--json"])
        .output()
        .unwrap();
    assert!(summary.status.success(), "{:?}", summary.stderr);
    let summary: serde_json::Value = serde_json::from_slice(&summary.stdout).unwrap();
    assert_eq!(summary["schema_version"], "1.0");
    assert_eq!(summary["command"], "health");
    assert!(
        summary["data"]["collection_digest"]
            .as_str()
            .unwrap()
            .starts_with("collection:sha256:")
    );
    assert!(
        summary["data"]["counts_by_kind"]["unused-file"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let listed = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "health",
            "list",
            "--kind",
            "unused-file",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(listed.status.success(), "{:?}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["command"], "health.list");
    assert_eq!(
        listed["data"]["collection_digest"],
        summary["data"]["collection_digest"]
    );
    let findings = listed["data"]["findings"].as_array().unwrap();
    let unused = findings
        .iter()
        .find(|finding| finding["subject_id"] == "file:src/unused.rs")
        .expect("unused file finding");
    let finding_id = unused["id"].as_str().unwrap();
    let fingerprint = unused["fingerprint"].as_str().unwrap();

    let page = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "health",
            "list",
            "--kind",
            "unused-file",
            "--max-items",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(page.status.success(), "{:?}", page.stderr);
    let page: serde_json::Value = serde_json::from_slice(&page.stdout).unwrap();
    assert_eq!(page["command"], "health.list");
    assert_eq!(page["items"].as_array().unwrap().len(), 1);

    let shown = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store, "health", "show", finding_id, "--json"])
        .output()
        .unwrap();
    assert!(shown.status.success(), "{:?}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["command"], "health.show");
    assert_eq!(shown["scan_id"], "health-scan");
    assert_eq!(shown["data"]["id"], finding_id);

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store, "health", "show", "not-a-finding"])
        .assert()
        .code(2);

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store, "cleanup"])
        .assert()
        .code(2);
    for arguments in [
        vec!["cleanup", "--kind", "invalid"],
        vec!["cleanup", "--kind", "unused-file", "--severity", "invalid"],
        vec![
            "cleanup",
            "--kind",
            "unused-file",
            "--confidence",
            "invalid",
        ],
    ] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .arg("--store")
            .arg(store)
            .args(arguments)
            .assert()
            .code(2);
    }

    let cleanup = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-file",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cleanup.status.success(), "{:?}", cleanup.stderr);
    let cleanup: serde_json::Value = serde_json::from_slice(&cleanup.stdout).unwrap();
    assert_eq!(
        cleanup["data"]["collection_digest"],
        listed["data"]["collection_digest"]
    );

    let baseline = root.path().join("baseline.json");
    let write_baseline = |records: serde_json::Value| {
        fs::write(
            &baseline,
            serde_json::to_vec_pretty(&json!({ "findings": records })).unwrap(),
        )
        .unwrap();
    };

    write_baseline(json!([]));
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-file",
            "--all",
            "--baseline",
            baseline.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("new"));

    let json_gate = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-file",
            "--all",
            "--baseline",
            baseline.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(json_gate.status.code(), Some(1));
    let json_gate: serde_json::Value =
        serde_json::from_slice(&json_gate.stdout).expect("baseline JSON stays one document");
    assert_eq!(json_gate["command"], "health.list");

    write_baseline(json!([{
        "id": finding_id,
        "fingerprint": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "severity": unused["severity"],
        "confidence": unused["confidence"],
        "resolved": false
    }]));
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-file",
            "--all",
            "--baseline",
            baseline.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));

    write_baseline(json!([{
        "id": finding_id,
        "fingerprint": fingerprint,
        "severity": "info",
        "confidence": "indeterminate",
        "resolved": false
    }]));
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-file",
            "--all",
            "--baseline",
            baseline.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("regressed"));

    write_baseline(json!([{
        "id": finding_id,
        "fingerprint": fingerprint,
        "severity": unused["severity"],
        "confidence": unused["confidence"],
        "resolved": false
    }]));
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-type",
            "--all",
            "--baseline",
            baseline.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("resolved"));

    write_baseline(json!([{
        "id": finding_id,
        "fingerprint": fingerprint,
        "severity": unused["severity"],
        "confidence": unused["confidence"],
        "resolved": true
    }]));
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "cleanup",
            "--kind",
            "unused-file",
            "--all",
            "--baseline",
            baseline.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("reappeared"));

    let audit = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "audit",
            "--changed",
            "HEAD",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(audit.status.success(), "{:?}", audit.stderr);
    let audit: serde_json::Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(audit["command"], "audit");
    assert_eq!(audit["scan_id"], "health-scan");
    assert!(
        audit["data"]["collection_digest"]
            .as_str()
            .unwrap()
            .starts_with("collection:sha256:")
    );

    let audit_page = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args([
            "--store",
            store,
            "audit",
            "--changed",
            "HEAD",
            "--max-items",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(audit_page.status.success(), "{:?}", audit_page.stderr);
    let audit_page: serde_json::Value = serde_json::from_slice(&audit_page.stdout).unwrap();
    assert_eq!(audit_page["scan_id"], "health-scan");

    let hotspots = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", store, "hotspots", "--all", "--json"])
        .output()
        .unwrap();
    assert!(hotspots.status.success(), "{:?}", hotspots.stderr);
    let hotspots: serde_json::Value = serde_json::from_slice(&hotspots.stdout).unwrap();
    assert_eq!(hotspots["command"], "hotspots");
    assert!(
        hotspots["data"]["collection_digest"]
            .as_str()
            .unwrap()
            .starts_with("collection:sha256:")
    );
    let hotspot = &hotspots["data"]["findings"][0];
    assert_eq!(hotspot["confidence"], "probable");
    for layer in [
        "fan_in",
        "fan_out",
        "reverse_impact",
        "git_churn",
        "runtime",
    ] {
        assert!(hotspot["hotspot_scores"][layer].is_object(), "{layer}");
        assert!(hotspot["hotspot_scores"][layer]["raw"].is_u64());
        assert!(hotspot["hotspot_scores"][layer]["normalized_basis_points"].is_u64());
        assert!(hotspot["hotspot_scores"][layer]["weight_basis_points"].is_u64());
        assert!(hotspot["hotspot_scores"][layer]["available"].is_boolean());
    }
    assert!(hotspot["hotspot_scores"]["total"].is_u64());
}

fn seed_issue_458_health_store(store_path: &Path, root: &Path) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    let scan_id = "health-store-root";
    store.start_scan(scan_id, root, false).unwrap();
    let coverage = json!({
        "profiles": 1,
        "files_discovered": 0,
        "files_analyzed": 0,
        "files_skipped": 0,
        "dependency_sites": 1,
        "resolved": 0,
        "candidates": 0,
        "external": 1,
        "unresolved": 0,
        "unsupported_syntax": 0,
        "project_code_executed": false,
        "completeness": ["semantic-complete"],
        "reasons": []
    });
    let common = |event: &str, seq: u64| {
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "health-fixture",
            "adapter_version": "1.0",
            "seq": seq
        })
    };

    let mut started = common("scan_started", 1);
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();

    let mut profile = common("profile_declared", 2);
    profile["profile"] = json!({
        "id": "fixture:web",
        "language": "typescript",
        "features": [],
        "environment": {},
        "properties": {}
    });
    store.ingest_event(&profile).unwrap();

    let mut package = common("node_upsert", 3);
    package["node"] = json!({
        "id": "package:target",
        "kind": "package_instance",
        "locator": "npm:target@1.0.0",
        "display_name": "target",
        "properties": {
            "name": "target",
            "manifest_path": "package.json"
        }
    });
    store.ingest_event(&package).unwrap();

    let mut external = common("node_upsert", 4);
    external["node"] = json!({
        "id": "external:example-dep",
        "kind": "external_system",
        "locator": "npm:example-dep",
        "display_name": "example-dep",
        "properties": {}
    });
    store.ingest_event(&external).unwrap();

    let mut site = common("dependency_site", 5);
    site["site"] = json!({
        "id": "site:target-example-dep",
        "source": "package:target",
        "kind": "package_dependency",
        "specifier": "example-dep",
        "resolution_status": "external",
        "target_ids": ["external:example-dep"],
        "profile_id": "fixture:web",
        "condition": {"op": "all", "conditions": []},
        "precision": "exact",
        "reason": "package_not_installed"
    });
    store.ingest_event(&site).unwrap();

    let mut edge = common("edge_upsert", 6);
    edge["edge"] = json!({
        "id": "edge:target-example-dep",
        "source": "package:target",
        "target": "external:example-dep",
        "kind": "depends_on",
        "site_id": "site:target-example-dep",
        "phase": "source",
        "environment": "host",
        "profile_id": "fixture:web",
        "condition": {"op": "all", "conditions": []},
        "resolution_status": "external",
        "precision": "exact",
        "generated": false
    });
    store.ingest_event(&edge).unwrap();

    let mut profile_completed = common("profile_completed", 7);
    profile_completed["profile_id"] = json!("fixture:web");
    profile_completed["coverage"] = coverage.clone();
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = common("scan_completed", 8);
    completed["coverage"] = coverage;
    store.ingest_event(&completed).unwrap();
    store.finish_scan(scan_id, "completed", None, true).unwrap();
}

#[test]
fn issue_458_health_with_explicit_store_uses_snapshot_repository_root() {
    let temporary = tempfile::tempdir().unwrap();
    let target = temporary.path().join("target");
    let unrelated = temporary.path().join("unrelated");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(
        target.join("package.json"),
        r#"{"name":"target","private":true,"dependencies":{"example-dep":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        unrelated.join("package.json"),
        r#"{"name":"unrelated","private":true,"dependencies":{"unrelated-lib":"1.0.0"}}"#,
    )
    .unwrap();
    let store_path = temporary.path().join("store.sqlite");
    seed_issue_458_health_store(&store_path, &target);

    for cwd in [&target, &unrelated] {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(cwd)
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "--scan-id",
                "health-store-root",
                "health",
                "list",
                "--kind",
                "manifest-mismatch",
                "--all",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "cwd={}: {}",
            cwd.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["command"], "health.list");
        assert_eq!(document["scan_id"], "health-store-root");
        assert_eq!(document["data"]["findings"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn issue_458_snapshot_queries_remain_available_after_the_repository_moves() {
    let temporary = tempfile::tempdir().unwrap();
    let target = temporary.path().join("repository");
    fs::create_dir(&target).unwrap();
    let store_path = temporary.path().join("store.sqlite");
    seed_issue_458_health_store(&store_path, &target);
    fs::rename(&target, temporary.path().join("moved-repository")).unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(temporary.path())
        .args([
            "--store",
            store_path.to_str().unwrap(),
            "deps",
            "package:target",
            "--json",
        ])
        .assert()
        .success();
}

/// 配布物は `depgraph-v0.8.0` のような別名で置かれる。`--store` の扱いを
/// 実行ファイルの名前から推測していると、別名では照会が拒否される。
#[test]
fn explicit_store_works_from_another_cwd_under_any_executable_name() {
    let temporary = tempfile::tempdir().unwrap();
    let repository = temporary.path().join("repository");
    let elsewhere = temporary.path().join("elsewhere");
    let links = temporary.path().join("links");
    for directory in [&repository, &elsewhere, &links] {
        fs::create_dir(directory).unwrap();
    }
    fs::write(repository.join("README.md"), "fixture\n").unwrap();
    let binary = PathBuf::from(Command::cargo_bin("depgraph").unwrap().get_program());
    let versioned = |name: &str| links.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));

    // Linux の current_exe はリンク先を返すため、改名したコピーでも確かめる。
    let renamed = versioned("depgraph-renamed");
    fs::copy(&binary, &renamed).unwrap();
    let mut executables = vec![binary.clone(), renamed];
    #[cfg(unix)]
    {
        let link = versioned("depgraph-v0.8.0");
        std::os::unix::fs::symlink(&binary, &link).unwrap();
        executables.push(link);
    }

    for (index, executable) in executables.iter().enumerate() {
        let store_path = temporary.path().join(format!("store-{index}.sqlite"));
        let run = |cwd: &Path, args: &[&str], code: i32| {
            let assertion = Command::new(executable)
                .current_dir(cwd)
                .arg("--store")
                .arg(&store_path)
                .args(args)
                .assert()
                .code(code);
            assertion.get_output().stdout.clone()
        };
        let json = |bytes: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        let root = repository.to_str().unwrap();
        let scan = json(run(&elsewhere, &["scan", root, "--json"], 0));
        assert_eq!(scan["status"], "completed", "{}", executable.display());

        let created = json(run(
            &elsewhere,
            &["snapshot", "create", "base", "--json"],
            0,
        ));
        let snapshot_id = &created["data"]["snapshot"]["id"];
        assert!(snapshot_id.is_string());
        let current = json(run(
            &elsewhere,
            &["snapshot", "show", "current", "--json"],
            0,
        ));
        assert_eq!(&current["data"]["id"], snapshot_id);
        let exported = json(run(&elsewhere, &["export", "--format", "json"], 0));
        assert!(exported["nodes"].is_array());

        // root を明示した doctor は、専用 Store でもその root に限る。
        let foreign_root = elsewhere.to_str().unwrap();
        let doctor = json(run(
            &elsewhere,
            &["doctor", "--root", foreign_root, "--json"],
            0,
        ));
        assert!(doctor.get("latest_successful_scan_id").is_none());

        // 2 つ目の root が加わった共用 Store では、cwd の所属だけを使う。
        run(&elsewhere, &["scan", ".", "--json"], 0);
        run(temporary.path(), &["snapshot", "show", "current"], 2);
        let own = json(run(
            &repository,
            &["snapshot", "show", "current", "--json"],
            0,
        ));
        assert_eq!(&own["data"]["id"], snapshot_id);
    }
}

#[test]
fn issue_440_hotspot_invalid_weight_uses_invalid_input_exit_code() {
    Command::cargo_bin("depgraph")
        .unwrap()
        .args(["hotspots", "--weight-fan-in", "10001"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("invalid service input"));
}

#[test]
fn issue_438_health_audit_cli_missing_base_keeps_placeholders_blast_and_digest_stable() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store_path = cache.path().join("graph.db");
    fs::create_dir_all(root.path().join("src")).unwrap();
    run_git(root.path(), &["init"]);
    run_git(root.path(), &["config", "user.name", "health"]);
    run_git(
        root.path(),
        &["config", "user.email", "health@example.test"],
    );
    fs::write(root.path().join("src/unused.rs"), "pub fn unused() {}\n").unwrap();
    fs::write(root.path().join("src/used.rs"), "pub fn used() {}\n").unwrap();
    fs::write(root.path().join("src/lib.rs"), "mod used;\n").unwrap();
    run_git(root.path(), &["add", "."]);
    run_git(root.path(), &["commit", "-m", "base"]);
    let base_revision = run_git(root.path(), &["rev-parse", "HEAD"]);

    fs::write(
        root.path().join("src/unused.rs"),
        "pub fn unused() { println!(\"after\"); }\n",
    )
    .unwrap();
    run_git(root.path(), &["add", "."]);
    run_git(root.path(), &["commit", "-m", "snapshot after base"]);
    let after_revision = run_git(root.path(), &["rev-parse", "HEAD"]);
    seed_issue_423_health_store(
        &store_path,
        root.path(),
        "health-after-missing-base",
        &after_revision,
        true,
    );

    fs::write(root.path().join("notes.txt"), "later change\n").unwrap();
    run_git(root.path(), &["add", "."]);
    run_git(root.path(), &["commit", "-m", "change after snapshot"]);

    let audit = || {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .args([
                "--store",
                store_path.to_str().unwrap(),
                "audit",
                "--changed",
                &base_revision,
                "--all",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let first = audit();
    let second = audit();
    assert!(first["data"]["before_snapshot_id"].is_null());
    assert_eq!(
        first["data"]["collection_digest"],
        second["data"]["collection_digest"]
    );
    assert_eq!(first["data"]["findings"], second["data"]["findings"]);
    let findings = first["data"]["findings"].as_array().unwrap();
    let degraded = findings
        .iter()
        .filter(|finding| {
            matches!(
                finding["kind"].as_str(),
                Some("new-cycle") | Some("new-boundary-violation") | Some("public-api-change")
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(degraded.len(), 3);
    for finding in degraded {
        assert_eq!(finding["confidence"], "indeterminate");
        assert!(
            finding["subject_id"]
                .as_str()
                .unwrap()
                .starts_with("degraded:")
        );
        assert!(
            finding["blockers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|blocker| { blocker["kind"] == "missing-base-snapshot" })
        );
    }
    assert!(
        findings
            .iter()
            .any(|finding| finding["kind"] == "wide-blast-radius")
    );
}

/// The bundled Web worker and a Node.js >= 24 runtime are build products of
/// `workers/web`; `cargo test` alone does not produce them.
fn web_worker_for_e2e() -> Option<PathBuf> {
    let worker = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../workers/web/dist/worker.mjs");
    if !worker.is_file() {
        eprintln!("skipping Web E2E: {} is not built", worker.display());
        return None;
    }
    let version = std::process::Command::new("node")
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());
    let major = version
        .as_deref()
        .and_then(|value| value.strip_prefix('v'))
        .and_then(|value| value.split('.').next())
        .and_then(|value| value.parse::<u32>().ok());
    if major.is_none_or(|major| major < 24) {
        eprintln!("skipping Web E2E: Node.js >= 24 is required, found {version:?}");
        return None;
    }
    Some(worker)
}

fn write_next_checkout_project(root: &Path) {
    fs::create_dir_all(root.join("src/lib")).unwrap();
    fs::create_dir_all(root.join("src/app/checkout")).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"checkout-e2e","version":"0.1.0","private":true,"dependencies":{"next":"15.0.0","react":"19.0.0","react-dom":"19.0.0","stripe":"18.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("tsconfig.json"),
        r#"{"compilerOptions":{"target":"ES2022","module":"esnext","moduleResolution":"bundler","jsx":"preserve","strict":true},"include":["src/**/*.ts","src/**/*.tsx"]}"#,
    )
    .unwrap();
    fs::write(
        root.join("src/lib/payment.ts"),
        "import Stripe from \"stripe\";\n\nconst stripe = new Stripe(\"\");\n\nexport async function charge(amount: number): Promise<string> {\n  const intent = await stripe.paymentIntents.create({ amount, currency: \"jpy\" });\n  return intent.id;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib/cart.ts"),
        "import { charge } from \"./payment\";\n\nexport async function checkout(total: number): Promise<string> {\n  return charge(total);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/app/checkout/page.tsx"),
        "import { checkout } from \"../../lib/cart\";\n\nexport default async function CheckoutPage() {\n  const id = await checkout(1000);\n  return <main>Payment {id}</main>;\n}\n",
    )
    .unwrap();
}

#[test]
fn web_metadata_the_worker_could_not_read_is_reported_once_and_is_not_complete() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let write = |path: &str, contents: &str| {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    };
    write(
        "package.json",
        r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    );
    for package in ["a", "b"] {
        write(
            &format!("packages/{package}/package.json"),
            &format!(r#"{{"name":"{package}","version":"1.0.0"}}"#),
        );
        write(
            &format!("packages/{package}/tsconfig.json"),
            r#"{"extends":"../../tsconfig.base.json"}"#,
        );
        write(
            &format!("packages/{package}/src/index.ts"),
            "export const value = 1;\n",
        );
    }
    let store = cache.path().join("graph.sqlite");
    let scan = || web_scan_report(&worker, root.path(), &store, &["--no-cache"]);

    write("tsconfig.base.json", "{}");
    let readable = scan();
    assert_eq!(web_problems(&readable), Vec::<String>::new());
    assert_eq!(
        readable["coverage"]["completeness"],
        serde_json::json!(["semantic-complete", "syntax-complete"])
    );

    write(
        "tsconfig.base.json",
        r#"{"extends":"@tsconfig/node24/tsconfig.json"}"#,
    );
    write("package-lock.json", "{\n<<<<<<< HEAD\n");
    let unreadable = scan();
    assert_eq!(
        web_problems(&unreadable),
        [
            "web.lockfile_invalid package-lock.json",
            "web.static_config_unresolved tsconfig.base.json",
        ]
    );
    assert_eq!(
        unreadable["coverage"]["completeness"],
        serde_json::json!([])
    );
}

#[test]
fn cached_scan_reports_shared_web_metadata_after_only_one_reader_changes() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    const UNREADABLE_PATHS: &str = r#"{"compilerOptions":{"paths":{"@x/*":["./a/*/b/*"]}}}"#;
    const CONFIG: &str = "config/tsconfig.shared.json";
    const IN_PACKAGE: &str = "packages/a/tsconfig.shared.json";
    let extending = |path: &str, options: &str| {
        format!(r#"{{"extends":"../../{path}","compilerOptions":{{{options}}}}}"#)
    };
    let own = || "{}".to_owned();
    let overriding = |path: &str| extending(path, r#""paths":{}"#);
    // The configs of packages a and b in consecutive scans, and the file that
    // the last scan must report. Only one package changes in between.
    let cases = [
        (
            "a stops reading",
            [extending(CONFIG, ""), extending(CONFIG, "")],
            [own(), extending(CONFIG, "")],
            Some(CONFIG),
        ),
        (
            "b stops reading",
            [extending(CONFIG, ""), extending(CONFIG, "")],
            [extending(CONFIG, ""), own()],
            Some(CONFIG),
        ),
        (
            "a starts using the paths",
            [overriding(CONFIG), overriding(CONFIG)],
            [extending(CONFIG, ""), overriding(CONFIG)],
            Some(CONFIG),
        ),
        (
            "a stops using the paths",
            [extending(CONFIG, ""), overriding(CONFIG)],
            [overriding(CONFIG), overriding(CONFIG)],
            None,
        ),
        (
            "b starts reading a file of a",
            [own(), own()],
            [own(), extending(IN_PACKAGE, "")],
            Some(IN_PACKAGE),
        ),
    ];
    for (name, before, after, reported) in cases {
        let root = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        let write = |path: &str, contents: &str| {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        };
        write(
            "package.json",
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        );
        write(CONFIG, UNREADABLE_PATHS);
        write(IN_PACKAGE, UNREADABLE_PATHS);
        for package in ["a", "b"] {
            write(
                &format!("packages/{package}/package.json"),
                &format!(r#"{{"name":"{package}","version":"1.0.0"}}"#),
            );
            // A nearer config hides the package's own one from its sources.
            write(&format!("packages/{package}/src/tsconfig.json"), "{}");
            write(
                &format!("packages/{package}/src/index.ts"),
                "export const value = 1;\n",
            );
        }
        let store = cache.path().join("graph.sqlite");
        let mut report = serde_json::Value::Null;
        for configs in [before, after] {
            for (package, config) in ["a", "b"].into_iter().zip(configs) {
                write(&format!("packages/{package}/tsconfig.json"), &config);
            }
            report = web_scan_report(&worker, root.path(), &store, &[]);
        }
        let expected: Vec<_> = reported
            .iter()
            .map(|path| format!("web.static_config_unresolved {path}"))
            .collect();
        assert_eq!(web_problems(&report), expected, "{name}");
        assert_eq!(
            report["coverage"]["completeness"]
                .as_array()
                .unwrap()
                .is_empty(),
            reported.is_some(),
            "{name}"
        );
    }
}

fn web_scan_report(
    worker: &Path,
    root: &Path,
    store: &Path,
    arguments: &[&str],
) -> serde_json::Value {
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_WEB_WORKER", worker)
        .arg("--store")
        .arg(store)
        .arg("scan")
        .arg(root)
        .arg("--json")
        .args(arguments)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&output).unwrap()
}

/// Code and path of every diagnostic above `info`.
fn web_problems(report: &serde_json::Value) -> Vec<String> {
    let mut problems = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|diagnostic| diagnostic["severity"] != "info")
        .map(|diagnostic| {
            format!(
                "{} {}",
                diagnostic["code"].as_str().unwrap(),
                diagnostic["path"].as_str().unwrap()
            )
        })
        .collect::<Vec<_>>();
    problems.sort();
    problems
}

#[test]
fn next_semantic_route_reaches_and_is_impacted_by_implementation_symbols() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    write_next_checkout_project(root.path());
    let store = cache.path().join("graph.sqlite");
    let depgraph = |arguments: &[&str]| {
        let mut command = Command::cargo_bin("depgraph").unwrap();
        command
            .env("DEPGRAPH_WEB_WORKER", &worker)
            .arg("--store")
            .arg(&store)
            .args(arguments);
        command.assert().success().get_output().stdout.clone()
    };
    depgraph(&["scan", root.path().to_str().unwrap()]);

    let why: serde_json::Value = serde_json::from_slice(&depgraph(&[
        "why",
        "route:next:app:page:/checkout",
        "symbol:charge",
        "--json",
    ]))
    .unwrap();
    let path = &why["data"];
    assert_eq!(path["path_found"], true, "{why:#}");
    let kinds: Vec<&str> = path["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["edge"]["kind"].as_str().unwrap())
        .collect();
    // implemented_by -> calls and declared_in -> imports are equally short.
    assert_eq!(kinds.len(), 4, "{why:#}");
    assert_eq!(kinds[0], "renders", "{why:#}");
    assert!(
        matches!(kinds[1], "implemented_by" | "declared_in"),
        "{why:#}"
    );

    let why_definition: serde_json::Value = serde_json::from_slice(&depgraph(&[
        "why",
        "route:next:app:page:/checkout",
        "symbol:CheckoutPage",
        "--json",
    ]))
    .unwrap();
    let definition_kinds: Vec<&str> = why_definition["data"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["edge"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        definition_kinds,
        ["renders", "implemented_by"],
        "{why_definition:#}"
    );

    let impact: serde_json::Value =
        serde_json::from_slice(&depgraph(&["impact", "symbol:charge", "--json"])).unwrap();
    let impacted_kinds: Vec<&str> = impact["data"]["impacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["node"]["kind"].as_str())
        .collect();
    assert!(impacted_kinds.contains(&"component"), "{impact:#}");
    assert!(impacted_kinds.contains(&"route"), "{impact:#}");

    // A module-level import is file-sourced; declared_in links the component
    // to its declaring file so the route reaches the external package.
    let why_package: serde_json::Value = serde_json::from_slice(&depgraph(&[
        "why",
        "route:next:app:page:/checkout",
        "package:stripe",
        "--json",
    ]))
    .unwrap();
    let package_path = &why_package["data"];
    assert_eq!(package_path["path_found"], true, "{why_package:#}");
    let package_kinds: Vec<&str> = package_path["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["edge"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(package_kinds.first(), Some(&"renders"), "{why_package:#}");
    assert!(package_kinds.contains(&"declared_in"), "{why_package:#}");

    let file_impact: serde_json::Value =
        serde_json::from_slice(&depgraph(&["impact", "path:src/lib/payment.ts", "--json"]))
            .unwrap();
    let file_impacted_kinds: Vec<&str> = file_impact["data"]["impacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["node"]["kind"].as_str())
        .collect();
    assert!(
        file_impacted_kinds.contains(&"component"),
        "{file_impact:#}"
    );
    assert!(file_impacted_kinds.contains(&"route"), "{file_impact:#}");
}

/// A Rust snapshot whose profile fell back to syntax-only, as the Rust worker
/// records it after the HIR memory budget (Issue #579).
fn seed_issue_579_snapshot(store_path: &Path, root: &Path, degraded: bool, fanout: usize) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision("issue-579", root, false, Some("revision-579"))
        .unwrap();
    let coverage = |reasons: serde_json::Value| {
        json!({
            "profiles": 1,
            "files_discovered": 0,
            "files_analyzed": 0,
            "files_skipped": 0,
            "dependency_sites": 1 + fanout,
            "resolved": 1 + fanout,
            "candidates": 0,
            "external": 0,
            "unresolved": 0,
            "unsupported_syntax": 0,
            "project_code_executed": false,
            "completeness": [],
            "reasons": reasons
        })
    };
    let reasons = if degraded {
        json!(["rust-hir-memory-budget", "unresolved-sites"])
    } else {
        json!([])
    };
    let mut seq = 0_u64;
    let mut next = |event: &str| {
        seq += 1;
        json!({
            "event": event,
            "protocol_version": "1.0",
            "scan_id": "issue-579",
            "adapter": "rust",
            "adapter_version": "0.7.0",
            "seq": seq
        })
    };
    let mut started = next("scan_started");
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();
    let mut profile = next("profile_declared");
    profile["profile"] = json!({
        "id": "profile:rust",
        "language": "rust",
        "features": [],
        "environment": {},
        "properties": if degraded {
            json!({"rust_hir_mode": "syntax-only", "rust_hir_enable_gate": "memory-budget-syntax-only"})
        } else {
            json!({"rust_hir_mode": "full"})
        }
    });
    store.ingest_event(&profile).unwrap();
    for (id, path) in [("file:lib", "src/lib.rs"), ("file:model", "src/model.rs")] {
        let mut node = next("node_upsert");
        node["node"] = json!({
            "id": id,
            "kind": "file",
            "locator": format!("file:{path}"),
            "display_name": path,
            "properties": {"language": "rust"}
        });
        store.ingest_event(&node).unwrap();
    }
    let evidence = json!([{
        "kind": "source", "extractor": "rust-static", "extractor_version": "0.7.0",
        "path": "src/lib.rs", "start_line": 1, "start_column": 1,
        "end_line": 1, "end_column": 12, "properties": {}
    }]);
    let mut site = next("dependency_site");
    site["site"] = json!({
        "id": "site:use", "source": "file:lib", "kind": "rust_use",
        "specifier": "crate::model::Thing", "resolution_status": "resolved",
        "target_ids": ["file:model"], "profile_id": "profile:rust",
        "condition": {"op": "true"}, "precision": "exact", "evidence": evidence
    });
    store.ingest_event(&site).unwrap();
    let mut edge = next("edge_upsert");
    edge["edge"] = json!({
        "id": "edge:use", "source": "file:lib", "target": "file:model",
        "kind": "imports", "site_id": "site:use", "phase": "source",
        "environment": "host", "profile_id": "profile:rust",
        "condition": {"op": "true"}, "resolution_status": "resolved",
        "precision": "exact", "generated": false, "evidence": evidence
    });
    store.ingest_event(&edge).unwrap();
    // Extra files that import the model, so a dependents page can fill its budget.
    for index in 0..fanout {
        let id = format!("file:dependent{index:03}");
        let mut node = next("node_upsert");
        node["node"] = json!({
            "id": id, "kind": "file", "locator": format!("file:src/dependent{index:03}.rs"),
            "display_name": format!("src/dependent{index:03}.rs"), "properties": {"language": "rust"}
        });
        store.ingest_event(&node).unwrap();
        let site_id = format!("site:dependent{index:03}");
        let mut site = next("dependency_site");
        site["site"] = json!({
            "id": site_id, "source": id, "kind": "rust_use",
            "specifier": "crate::model::Thing", "resolution_status": "resolved",
            "target_ids": ["file:model"], "profile_id": "profile:rust",
            "condition": {"op": "true"}, "precision": "exact", "evidence": evidence
        });
        store.ingest_event(&site).unwrap();
        let mut edge = next("edge_upsert");
        edge["edge"] = json!({
            "id": format!("edge:dependent{index:03}"), "source": id, "target": "file:model",
            "kind": "imports", "site_id": site_id, "phase": "source",
            "environment": "host", "profile_id": "profile:rust",
            "condition": {"op": "true"}, "resolution_status": "resolved",
            "precision": "exact", "generated": false, "evidence": evidence
        });
        store.ingest_event(&edge).unwrap();
    }
    let mut profile_completed = next("profile_completed");
    profile_completed["profile_id"] = json!("profile:rust");
    profile_completed["coverage"] = coverage(reasons.clone());
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = next("scan_completed");
    completed["coverage"] = coverage(reasons);
    store.ingest_event(&completed).unwrap();
    store
        .finish_scan("issue-579", "completed", None, true)
        .unwrap();
}

#[test]
fn issue_579_dependents_report_a_syntax_only_rust_profile() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let degraded_store = temporary.path().join("degraded.sqlite");
    let full_store = temporary.path().join("full.sqlite");
    seed_issue_579_snapshot(&degraded_store, &root, true, 0);
    seed_issue_579_snapshot(&full_store, &root, false, 0);
    let run = |store: &Path, arguments: &[&str]| {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .arg("--store")
            .arg(store)
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let expected = json!([{
        "profile_id": "profile:rust",
        "language": "rust",
        "analysis_mode": "syntax-only",
        "reasons": ["rust-hir-memory-budget"]
    }]);
    for (command, selector) in [("dependents", "id:file:model"), ("deps", "id:file:lib")] {
        for extra in [&[][..], &["--all"][..]] {
            let mut arguments = vec![command, selector, "--json"];
            arguments.extend_from_slice(extra);
            let degraded: serde_json::Value =
                serde_json::from_str(&run(&degraded_store, &arguments)).unwrap();
            assert_eq!(
                degraded["analysis_degradations"], expected,
                "{arguments:?}: {degraded}"
            );
            let full: serde_json::Value =
                serde_json::from_str(&run(&full_store, &arguments)).unwrap();
            assert!(
                full.get("analysis_degradations").is_none(),
                "{arguments:?}: {full}"
            );
        }
        let text = run(&degraded_store, &[command, selector]);
        assert!(
            text.contains(
                "degraded analysis: rust profile profile:rust ran in syntax-only mode (rust-hir-memory-budget)"
            ),
            "{text}"
        );
        assert!(!run(&full_store, &[command, selector]).contains("degraded analysis"));
    }
}

#[test]
fn issue_579_degraded_profiles_count_toward_the_page_byte_budget() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("degraded.sqlite");
    seed_issue_579_snapshot(&store, &root, true, 120);
    // Without reserving the degraded profiles, page selection can fill the
    // budget and adding them afterwards overflows it. Sweeping budgets across
    // more than one page item makes some selection end within the metadata
    // size of the budget.
    for budget in (8_192_usize..9_728).step_by(32) {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .arg("--store")
            .arg(&store)
            .args([
                "dependents",
                "id:file:model",
                "--json",
                "--max-items",
                "1000",
                "--max-bytes",
            ])
            .arg(budget.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "budget {budget}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.trim_end().len() <= budget,
            "budget {budget}: {}",
            stdout.len()
        );
        let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            value["analysis_degradations"][0]["analysis_mode"],
            "syntax-only"
        );
        let returned = value["returned_items"].as_u64().unwrap();
        assert!(returned > 0 && returned < 121, "{value}");
    }
}

/// `src/user.rs` imports `src/model.rs` at file level and calls into it
/// through symbols; `src/other.rs` reaches the model only through the `use`
/// item of the module `other`, which `src/lib.rs` declares (Issue #623).
fn seed_issue_623_snapshot(store_path: &Path, root: &Path) {
    let mut store = depgraph_store::Store::open(store_path).unwrap();
    store
        .start_scan_with_revision("issue-623", root, false, Some("revision-623"))
        .unwrap();
    let coverage = json!({
        "profiles": 1, "files_discovered": 0, "files_analyzed": 0, "files_skipped": 0,
        "dependency_sites": 1, "resolved": 1, "candidates": 0, "external": 0,
        "unresolved": 0, "unsupported_syntax": 0, "project_code_executed": false,
        "completeness": [], "reasons": []
    });
    let mut seq = 0_u64;
    let mut next = |event: &str| {
        seq += 1;
        json!({
            "event": event, "protocol_version": "1.0", "scan_id": "issue-623",
            "adapter": "rust", "adapter_version": "0.7.0", "seq": seq
        })
    };
    let mut started = next("scan_started");
    started["root"] = json!(root.to_string_lossy());
    started["project_code_executed"] = json!(false);
    started["safe_mode"] = json!(true);
    store.ingest_event(&started).unwrap();
    let mut profile = next("profile_declared");
    profile["profile"] = json!({
        "id": "profile:rust", "language": "rust", "features": [], "environment": {},
        "properties": {"rust_hir_mode": "full"}
    });
    store.ingest_event(&profile).unwrap();
    let files = [
        ("file:lib", "src/lib.rs"),
        ("file:model", "src/model.rs"),
        ("file:other", "src/other.rs"),
        ("file:user", "src/user.rs"),
    ];
    for (id, path) in files {
        let mut node = next("node_upsert");
        node["node"] = json!({
            "id": id, "kind": "file", "locator": format!("file:{path}"),
            "display_name": path, "properties": {"language": "rust", "path": path}
        });
        store.ingest_event(&node).unwrap();
    }
    for (id, kind, path) in [
        ("module:other", "module", "src/lib.rs"),
        ("type:thing", "type", "src/model.rs"),
        ("symbol:make", "symbol", "src/model.rs"),
        ("symbol:run", "symbol", "src/user.rs"),
    ] {
        let mut node = next("node_upsert");
        node["node"] = json!({
            "id": id, "kind": kind, "locator": format!("rust-{kind}:{id}"),
            "display_name": id, "properties": {"language": "rust", "source_path": path}
        });
        store.ingest_event(&node).unwrap();
    }
    let evidence = |path: &str, line: u64| {
        json!([{
            "kind": "semantic", "extractor": "rust-analyzer-hir", "extractor_version": "0.7.0",
            "path": path, "start_line": line, "start_column": 1,
            "end_line": line, "end_column": 12, "properties": {}
        }])
    };
    let mut site = next("dependency_site");
    site["site"] = json!({
        "id": "site:use", "source": "file:user", "kind": "rust_use",
        "specifier": "crate::model::Thing", "resolution_status": "resolved",
        "target_ids": ["file:model"], "profile_id": "profile:rust",
        "condition": {"op": "true"}, "precision": "exact", "evidence": evidence("src/user.rs", 1)
    });
    store.ingest_event(&site).unwrap();
    for (id, site_id, source, target, kind, phase, path, line) in [
        (
            "edge:use",
            Some("site:use"),
            "file:user",
            "file:model",
            "imports",
            "source",
            "src/user.rs",
            1,
        ),
        (
            "edge:mod",
            None,
            "file:lib",
            "module:other",
            "declares",
            "source",
            "src/lib.rs",
            1,
        ),
        (
            "edge:call",
            None,
            "symbol:run",
            "symbol:make",
            "calls",
            "semantic",
            "src/user.rs",
            3,
        ),
        (
            "edge:type",
            None,
            "symbol:run",
            "type:thing",
            "type_uses",
            "semantic",
            "src/user.rs",
            4,
        ),
        (
            "edge:import",
            None,
            "module:other",
            "type:thing",
            "imports",
            "semantic",
            "src/other.rs",
            1,
        ),
        (
            "edge:internal",
            None,
            "symbol:make",
            "type:thing",
            "type_uses",
            "semantic",
            "src/model.rs",
            2,
        ),
    ] {
        let mut edge = next("edge_upsert");
        edge["edge"] = json!({
            "id": id, "site_id": site_id, "source": source, "target": target, "kind": kind,
            "phase": phase, "environment": "host", "profile_id": "profile:rust",
            "condition": {"op": "true"}, "resolution_status": "resolved",
            "precision": "exact", "generated": false, "evidence": evidence(path, line)
        });
        store.ingest_event(&edge).unwrap();
    }
    let mut profile_completed = next("profile_completed");
    profile_completed["profile_id"] = json!("profile:rust");
    profile_completed["coverage"] = coverage.clone();
    store.ingest_event(&profile_completed).unwrap();
    let mut completed = next("scan_completed");
    completed["coverage"] = coverage;
    store.ingest_event(&completed).unwrap();
    store
        .finish_scan("issue-623", "completed", None, true)
        .unwrap();
}

fn run_issue_623(store: &Path, arguments: &[&str]) -> String {
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .arg("--store")
        .arg(store)
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Without `--rollup` the JSON output of `deps` / `dependents` is
/// byte-identical to the release before Issue #623. The digests were recorded
/// with the binary built from origin/main `70958ce` on this snapshot. The text
/// digests were recorded again when the edge lines started to name the node
/// paths next to their IDs.
#[test]
fn issue_623_dependency_lists_without_a_rollup_keep_their_bytes() {
    use sha2::{Digest, Sha256};
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("store.sqlite");
    seed_issue_623_snapshot(&store, &root);
    let mut digests = Vec::new();
    for (command, selector) in [("dependents", "id:file:model"), ("deps", "id:file:user")] {
        for extra in [
            &[][..],
            &["--json"][..],
            &["--all"][..],
            &["--all", "--json"][..],
        ] {
            let mut arguments = vec![command, selector];
            arguments.extend_from_slice(extra);
            let stdout = run_issue_623(&store, &arguments);
            digests.push(format!(
                "{} {:x}",
                arguments.join(" "),
                Sha256::digest(stdout.as_bytes())
            ));
        }
    }
    assert_eq!(digests, ISSUE_623_DEFAULT_OUTPUT_DIGESTS, "{digests:#?}");
}

const ISSUE_623_DEFAULT_OUTPUT_DIGESTS: [&str; 8] = [
    "dependents id:file:model dd73569057fbf9e1ad018a45034fafd091fd574612b43c1e224590398d32ed97",
    "dependents id:file:model --json cc4e6dece8da33e95942dd81ca8407b6603742b647230ae8afceed20de7b33d3",
    "dependents id:file:model --all 5bfdb14621ece533e3db025a8847bd782eba37a93717513fa8fc6e93ae150ad5",
    "dependents id:file:model --all --json 0250d7f87d8c27b733a6a8ba1fb95cafe180ffc3cdb80bbd7163fcd6195229b0",
    "deps id:file:user 30fd22ae755c4f437adf891c9c7944dcaec15c8b6bfd5d40ef3fb02d226cc67a",
    "deps id:file:user --json bacdc5a9cf1237ba8ad7c1845a2e6c7c4759302a469aac5a8ab0b75f5b0241e8",
    "deps id:file:user --all 5bfdb14621ece533e3db025a8847bd782eba37a93717513fa8fc6e93ae150ad5",
    "deps id:file:user --all --json 54795af2319b78e5d6fbf2189a3de026ce5c0beec804e28ba56212fb67c8becf",
];

#[test]
fn issue_623_rollup_symbols_groups_the_semantic_edges_by_file() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("store.sqlite");
    seed_issue_623_snapshot(&store, &root);
    let expected_dependents = json!({
        "rollup": "symbols",
        "status": "rolled_up",
        "owned_nodes": 2,
        "attributed_edges": 3,
        "unattributed_edges": 0,
        "total_files": 2,
        "files": [
            {
                "node_id": "file:other", "path": "src/other.rs", "edge_count": 1,
                "edge_kinds": [{"kind": "imports", "edge_count": 1}],
                "edge_ids": ["edge:import"], "file_edge": false
            },
            {
                "node_id": "file:user", "path": "src/user.rs", "edge_count": 2,
                "edge_kinds": [
                    {"kind": "calls", "edge_count": 1},
                    {"kind": "type_uses", "edge_count": 1}
                ],
                "edge_ids": ["edge:call", "edge:type"], "file_edge": true
            }
        ]
    });
    for extra in [&[][..], &["--all"][..]] {
        let mut arguments = vec![
            "dependents",
            "id:file:model",
            "--json",
            "--rollup",
            "symbols",
        ];
        arguments.extend_from_slice(extra);
        let with: serde_json::Value =
            serde_json::from_str(&run_issue_623(&store, &arguments)).unwrap();
        assert_eq!(with["symbol_rollup"], expected_dependents, "{arguments:?}");
        // The edge list itself is the one without the rollup.
        let mut plain_arguments = vec!["dependents", "id:file:model", "--json"];
        plain_arguments.extend_from_slice(extra);
        let plain: serde_json::Value =
            serde_json::from_str(&run_issue_623(&store, &plain_arguments)).unwrap();
        let mut stripped = with.clone();
        stripped.as_object_mut().unwrap().remove("symbol_rollup");
        if extra.is_empty() {
            // serialized_output_bytes counts the rollup too.
            stripped["serialized_output_bytes"] = plain["serialized_output_bytes"].clone();
        }
        assert_eq!(stripped, plain, "{arguments:?}");
    }

    // The `use` item of module `other` is written in src/other.rs.
    let other: serde_json::Value = serde_json::from_str(&run_issue_623(
        &store,
        &["deps", "id:file:other", "--json", "--rollup", "symbols"],
    ))
    .unwrap();
    assert_eq!(other["total_items"], 0, "{other}");
    assert_eq!(other["symbol_rollup"]["files"][0]["path"], "src/model.rs");
    assert_eq!(
        other["symbol_rollup"]["files"][0]["edge_ids"],
        json!(["edge:import"])
    );
    let lib: serde_json::Value = serde_json::from_str(&run_issue_623(
        &store,
        &["deps", "id:file:lib", "--json", "--rollup", "symbols"],
    ))
    .unwrap();
    assert_eq!(lib["symbol_rollup"]["owned_nodes"], 1);
    assert_eq!(lib["symbol_rollup"]["files"], json!([]));

    let text = run_issue_623(
        &store,
        &["dependents", "id:file:model", "--rollup", "symbols"],
    );
    assert!(
        text.contains(
            "symbol rollup: status=rolled_up; files=2/2; attributed_edges=3; unattributed_edges=0; owned_nodes=2"
        ),
        "{text}"
    );
    assert!(
        text.contains("  src/other.rs edges=1 [imports=1] (no file edge)\n"),
        "{text}"
    );
    assert!(
        text.contains("  src/user.rs edges=2 [calls=1, type_uses=1]\n"),
        "{text}"
    );

    // A selector that is not a file owns nothing.
    let symbol: serde_json::Value = serde_json::from_str(&run_issue_623(
        &store,
        &[
            "dependents",
            "id:symbol:make",
            "--json",
            "--rollup",
            "symbols",
        ],
    ))
    .unwrap();
    assert_eq!(symbol["symbol_rollup"]["status"], "root_not_file");

    // The rollup groups direct edges only.
    Command::cargo_bin("depgraph")
        .unwrap()
        .arg("--store")
        .arg(&store)
        .args([
            "dependents",
            "id:file:model",
            "--transitive",
            "--rollup",
            "symbols",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be used with"));
}

/// Text edge lines name the repository path of a file node and the display
/// name of any other node next to its ID, and the text `output_bytes` counts
/// the symbol rollup as the JSON `serialized_output_bytes` does.
#[test]
fn text_edge_lines_show_node_paths_and_count_the_rollup_bytes() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("store.sqlite");
    seed_issue_623_snapshot(&store, &root);
    let edge_line = "file:user (src/user.rs) --imports [source; resolved; exact; profile:rust]--> \
                     file:model (src/model.rs)\n";
    for arguments in [
        &["dependents", "id:file:model"][..],
        &["dependents", "id:file:model", "--all"][..],
        &["deps", "id:file:user"][..],
        &["deps", "id:file:user", "--all"][..],
        &["dependents", "id:file:model", "--rollup", "symbols"][..],
    ] {
        let text = run_issue_623(&store, arguments);
        assert!(text.contains(edge_line), "{arguments:?}: {text}");
    }
    let calls = run_issue_623(&store, &["deps", "id:symbol:run"]);
    assert!(
        calls.contains(
            "symbol:run (symbol:run in src/user.rs) --calls [semantic; resolved; exact; \
             profile:rust]--> symbol:make (symbol:make in src/model.rs)\n"
        ),
        "{calls}"
    );
    let why = run_issue_623(&store, &["why", "id:file:user", "id:file:model"]);
    assert!(why.contains("]--> file:model (src/model.rs)\n"), "{why}");

    for (command, selector) in [("dependents", "id:file:model"), ("deps", "id:file:user")] {
        let json: serde_json::Value = serde_json::from_str(&run_issue_623(
            &store,
            &[command, selector, "--json", "--rollup", "symbols"],
        ))
        .unwrap();
        let text = run_issue_623(&store, &[command, selector, "--rollup", "symbols"]);
        let header = text.lines().next().unwrap();
        assert!(
            header.ends_with(&format!(
                "; output_bytes={}",
                json["serialized_output_bytes"]
            )),
            "{command}: {header}"
        );
    }
}

/// `export --max-nodes` / `--max-edges` widen the export bounds up to
/// 1,000,000, and an export over a bound names the option to raise.
#[test]
fn export_max_nodes_and_max_edges_bound_the_exported_graph() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("store.sqlite");
    seed_issue_623_snapshot(&store, &root);
    let export = |extra: &[&str]| {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(&root)
            .arg("--store")
            .arg(&store)
            .args(["export", "--format", "json"])
            .args(extra)
            .output()
            .unwrap()
    };
    let default = export(&[]);
    assert!(default.status.success());
    let exact = export(&["--max-nodes", "8", "--max-edges", "6"]);
    assert!(
        exact.status.success(),
        "{}",
        String::from_utf8_lossy(&exact.stderr)
    );
    assert_eq!(exact.stdout, default.stdout);
    for (extra, code, message, hint) in [
        (
            &["--max-nodes", "7"][..],
            3,
            "request exhausted a service resource limit: export_nodes=7 (observed 8)",
            Some("hint: rerun with --max-nodes 8 or more (accepted 1..=1000000)"),
        ),
        (
            &["--max-edges", "5"][..],
            3,
            "request exhausted a service resource limit: export_edges=5 (observed 6)",
            Some("hint: rerun with --max-edges 6 or more (accepted 1..=1000000)"),
        ),
        (
            &["--max-nodes", "1000001"][..],
            2,
            "invalid service input: max_nodes must be in 1..=1000000",
            None,
        ),
        (
            &["--max-edges", "0"][..],
            2,
            "invalid service input: max_edges must be in 1..=1000000",
            None,
        ),
    ] {
        let output = export(extra);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{extra:?}: {stderr}");
        assert!(stderr.contains(message), "{extra:?}: {stderr}");
        match hint {
            Some(hint) => assert!(stderr.contains(hint), "{extra:?}: {stderr}"),
            None => assert!(!stderr.contains("hint:"), "{extra:?}: {stderr}"),
        }
    }
    // The file export accepts the same bounds.
    let to_file = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(&root)
        .arg("--store")
        .arg(&store)
        .args([
            "export",
            "--format",
            "json",
            "--max-nodes",
            "7",
            "--output",
            "graph.json",
        ])
        .output()
        .unwrap();
    assert_eq!(to_file.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&to_file.stderr).contains("hint: rerun with --max-nodes 8"));
    assert!(!root.join("graph.json").exists());
}

/// A Store without semantic edges, such as Rust in syntax-only mode, reports
/// why the rollup is empty next to its analysis_degradations (Issue #623).
#[test]
fn issue_623_rollup_of_a_syntax_only_store_reports_no_semantic_edges() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("degraded.sqlite");
    seed_issue_579_snapshot(&store, &root, true, 0);
    let value: serde_json::Value = serde_json::from_str(&run_issue_623(
        &store,
        &[
            "dependents",
            "id:file:model",
            "--json",
            "--rollup",
            "symbols",
        ],
    ))
    .unwrap();
    assert_eq!(value["symbol_rollup"]["status"], "no_semantic_edges");
    assert_eq!(value["symbol_rollup"]["files"], json!([]));
    assert_eq!(
        value["analysis_degradations"][0]["analysis_mode"],
        "syntax-only"
    );
    assert_eq!(value["total_items"], 1);
}

/// A page cursor is bound to `--rollup`, which takes part of the page budget;
/// without it the cursor keeps its legacy binding (Issue #623).
#[test]
fn issue_623_a_cursor_is_bound_to_the_rollup() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repository");
    fs::create_dir(&root).unwrap();
    let store = temporary.path().join("store.sqlite");
    seed_issue_579_snapshot(&store, &root, false, 3);
    let first = |rollup: bool| {
        let mut arguments = vec!["dependents", "id:file:model", "--json", "--max-items", "1"];
        if rollup {
            arguments.extend_from_slice(&["--rollup", "symbols"]);
        }
        let page: serde_json::Value =
            serde_json::from_str(&run_issue_623(&store, &arguments)).unwrap();
        page["next_cursor"].as_str().unwrap().to_owned()
    };
    let resume = |cursor: &str, rollup: bool| {
        let mut command = Command::cargo_bin("depgraph").unwrap();
        command.arg("--store").arg(&store).args([
            "dependents",
            "id:file:model",
            "--json",
            "--max-items",
            "1",
            "--cursor",
            cursor,
        ]);
        if rollup {
            command.args(["--rollup", "symbols"]);
        }
        command.output().unwrap().status.success()
    };
    let with = first(true);
    let without = first(false);
    assert!(resume(&with, true));
    assert!(resume(&without, false));
    assert!(!resume(&with, false));
    assert!(!resume(&without, true));
}

#[cfg(unix)]
#[test]
fn depgraph_store_dir_override_and_store_gc_workflow() {
    let store_base = tempfile::tempdir().unwrap();
    let active_root = fixture_root();
    let unnamed_root = fixture_root();
    let named_root = fixture_root();
    let worker_dir = tempfile::tempdir().unwrap();
    let worker = worker_dir.path().join("go-worker.sh");
    write_worker(&worker, &complete_worker("file:gc-node"));

    let scan_default_store = |root: &Path| {
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .env("DEPGRAPH_STORE_DIR", store_base.path())
            .env("DEPGRAPH_GO_WORKER", &worker)
            .args(["scan", root.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };

    scan_default_store(active_root.path());
    scan_default_store(unnamed_root.path());
    scan_default_store(named_root.path());

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(named_root.path())
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["snapshot", "create", "keep-base"])
        .assert()
        .code(0);

    let active_id = depgraph_core::repository_identity(active_root.path());
    let unnamed_id = depgraph_core::repository_identity(unnamed_root.path());
    let named_id = depgraph_core::repository_identity(named_root.path());

    let repos_dir = store_base.path().join("repositories");
    let active_db = repos_dir.join(&active_id).join("graph.db");
    let unnamed_db = repos_dir.join(&unnamed_id).join("graph.db");
    let named_db = repos_dir.join(&named_id).join("graph.db");
    assert!(active_db.is_file());
    assert!(unnamed_db.is_file());
    assert!(named_db.is_file());

    // Delete the two ephemeral checkouts so their stores become orphaned.
    drop(unnamed_root);
    drop(named_root);

    let dry_out = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["store", "gc", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["command"], "store.gc");
    assert_eq!(dry_json["data"]["dry_run"], true);
    assert_eq!(dry_json["data"]["scanned_entries"], 3);
    assert_eq!(dry_json["data"]["would_delete_count"], 1);
    assert_eq!(dry_json["data"]["active_count"], 1);
    assert_eq!(dry_json["data"]["skipped_count"], 1);
    let dry_entries = dry_json["data"]["entries"].as_array().unwrap();
    assert_eq!(dry_entries.len(), 3);
    let status_for = |entries: &[serde_json::Value], id: &str| -> String {
        entries
            .iter()
            .find(|entry| entry["identity"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing store gc entry for {id}"))["status"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(status_for(dry_entries, &active_id), "kept_active_root");
    assert_eq!(status_for(dry_entries, &unnamed_id), "would_delete");
    assert_eq!(
        status_for(dry_entries, &named_id),
        "skipped_named_snapshots"
    );
    assert!(unnamed_db.exists());

    // Default GC deletes only the unnamed ephemeral store.
    let gc_out = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["store", "gc", "--json"])
        .output()
        .unwrap();
    assert_eq!(gc_out.status.code(), Some(0));
    let gc_json: serde_json::Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    assert_eq!(gc_json["data"]["deleted_count"], 1);
    assert_eq!(gc_json["data"]["active_count"], 1);
    assert_eq!(gc_json["data"]["skipped_count"], 1);
    assert!(!unnamed_db.exists());
    assert!(named_db.exists());
    assert!(active_db.exists());

    // `--include-named` allows reclaiming the orphaned named store while keeping the active store.
    let include_named_out = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["store", "gc", "--include-named", "--json"])
        .output()
        .unwrap();
    assert_eq!(include_named_out.status.code(), Some(0));
    let include_named_json: serde_json::Value =
        serde_json::from_slice(&include_named_out.stdout).unwrap();
    assert_eq!(include_named_json["data"]["deleted_count"], 1);
    assert!(!named_db.exists());
    assert!(active_db.exists());

    // Passing `--store` to `store gc` is rejected as a usage error (exit code 2).
    Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["--store", active_db.to_str().unwrap(), "store", "gc"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be combined"));
}

#[cfg(unix)]
#[test]
fn repeated_scans_and_store_prune_bound_anonymous_snapshots_and_compact_db() {
    let store_base = tempfile::tempdir().unwrap();
    let root = fixture_root();
    fs::write(
        root.path().join(".depgraph.toml"),
        "schema_version = 1\n[store]\nauto_prune_on_scan = true\nretain_anonymous_snapshots = 2\nauto_vacuum_freelist_percent = 1\n",
    )
    .unwrap();
    let worker_dir = tempfile::tempdir().unwrap();
    let worker = worker_dir.path().join("go-worker.sh");
    write_worker(&worker, &complete_worker("file:prune-node"));

    let run_scan = |iteration: usize| {
        fs::write(
            root.path().join("go.mod"),
            format!("module example.com/prune{iteration}\n\ngo 1.24\n"),
        )
        .unwrap();
        let output = Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .env("DEPGRAPH_STORE_DIR", store_base.path())
            .env("DEPGRAPH_GO_WORKER", &worker)
            .args(["scan", ".", "--json"])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };

    run_scan(1);
    run_scan(2);
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["snapshot", "create", "pinned"])
        .assert()
        .code(0);

    for iteration in 3..=6 {
        run_scan(iteration);
    }

    let db_path = store_base
        .path()
        .join("repositories")
        .join(depgraph_core::repository_identity(root.path()))
        .join("graph.db");
    let inspection = depgraph_store::inspect_store_metadata_read_only(&db_path).unwrap();
    // Auto-retention keeps `pinned` (named) + 2 most recent anonymous snapshots = 3 total.
    assert_eq!(inspection.completed_snapshot_count, 3);
    assert_eq!(inspection.named_snapshot_count, 1);

    let prune_out = Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["store", "prune", "--keep-anonymous", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(prune_out.status.code(), Some(0));
    let prune_json: serde_json::Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert_eq!(prune_json["command"], "store.prune");
    assert_eq!(prune_json["data"]["keep_anonymous"], 1);
    assert_eq!(prune_json["data"]["report"]["protected_snapshots"], 2);
    assert_eq!(prune_json["data"]["report"]["snapshots_deleted"], 1);
    assert_eq!(prune_json["data"]["report"]["vacuum_executed"], "full");

    let after_inspection = depgraph_store::inspect_store_metadata_read_only(&db_path).unwrap();
    assert_eq!(after_inspection.completed_snapshot_count, 2);

    for selector in ["pinned", "current"] {
        Command::cargo_bin("depgraph")
            .unwrap()
            .current_dir(root.path())
            .env("DEPGRAPH_STORE_DIR", store_base.path())
            .args(["snapshot", "show", selector])
            .assert()
            .code(0);
    }

    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .env("DEPGRAPH_STORE_DIR", store_base.path())
        .args(["--scan-id", "some-scan", "store", "prune"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be combined"));

    // Invalid `.depgraph.toml` must fail with exit code 2 even with `--store` instead of
    // silently falling back to the default retention count.
    fs::write(
        root.path().join(".depgraph.toml"),
        "schema_version = 1\n[store]\nunknown_key = true\n",
    )
    .unwrap();
    Command::cargo_bin("depgraph")
        .unwrap()
        .current_dir(root.path())
        .args(["--store", db_path.to_str().unwrap(), "store", "prune"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(".depgraph.toml"));
    let unchanged_after_bad_config =
        depgraph_store::inspect_store_metadata_read_only(&db_path).unwrap();
    assert_eq!(unchanged_after_bad_config.completed_snapshot_count, 2);
}

const CLOUDFLARE_WORKERS_POLICY: &str = r#"
schema_version = 1

[policy]
schema_version = "1.0"

[[policy.rules]]
id = "entry-avoids-util"
kind = "forbidden_dependency"
severity = "warning"
source = { kind = "file", field = "path", match = "exact", value = "src/index.ts", cardinality = "one", exclude = [], scope = { paths = [], packages = [] } }
target = { kind = "file", field = "path", match = "exact", value = "src/util.ts", cardinality = "many", exclude = [], scope = { paths = [], packages = [] } }
profiles = { include = [], exclude = [] }
condition = { op = "all", conditions = [] }
precisions = ["exact"]
resolution_statuses = ["resolved"]
evidence = { kinds = ["source"], minimum_spans = 1, primary_only = true }
"#;

/// A Workers project without `@cloudflare/workers-types`: `cloudflare:workers`
/// is a runtime boundary, and TypeScript reports its declarations missing.
fn write_cloudflare_workers_project(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"cf-worker-e2e","version":"0.1.0","private":true}"#,
    )
    .unwrap();
    fs::write(
        root.join("tsconfig.json"),
        r#"{"compilerOptions":{"target":"ES2022","module":"esnext","moduleResolution":"bundler","strict":true},"include":["src/**/*.ts"]}"#,
    )
    .unwrap();
    fs::write(
        root.join("src/index.ts"),
        "import { WorkerEntrypoint } from \"cloudflare:workers\";\nimport type { ExecutionContext } from \"cloudflare:workers\";\nimport { greet } from \"./util\";\n\nexport default class Main extends WorkerEntrypoint {\n  run(ctx: ExecutionContext): string {\n    return greet(String(ctx));\n  }\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/util.ts"),
        "import { DurableObject } from \"cloudflare:workers\";\nimport type { DurableObjectState } from \"cloudflare:workers\";\n\nexport function greet(name: string): string {\n  return `hello ${name}`;\n}\n\nexport class Counter extends DurableObject {\n  constructor(state: DurableObjectState) {\n    super(state);\n  }\n}\n",
    )
    .unwrap();
    fs::write(root.join("src/extra.ts"), "export const extra = 1;\n").unwrap();
    fs::write(root.join(".depgraph.toml"), CLOUDFLARE_WORKERS_POLICY).unwrap();
}

fn copy_directory(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).unwrap();
        }
    }
}

struct WorkersScan {
    report: serde_json::Value,
    /// A failed scan commits no snapshot, so only a successful one is exported.
    graph: Option<serde_json::Value>,
}

fn workers_scan(
    worker: &Path,
    root: &Path,
    store: &Path,
    extra: &[&str],
    expected_code: i32,
) -> WorkersScan {
    workers_scan_with_env(worker, root, store, extra, expected_code, &[])
}

fn workers_scan_with_env(
    worker: &Path,
    root: &Path,
    store: &Path,
    extra: &[&str],
    expected_code: i32,
    env: &[(&str, &str)],
) -> WorkersScan {
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .env("DEPGRAPH_WEB_WORKER", worker)
        .envs(env.iter().copied())
        .arg("--store")
        .arg(store)
        .args(["scan", root.to_str().unwrap(), "--json"])
        .args(extra)
        .assert()
        .code(expected_code)
        .get_output()
        .clone();
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "{error}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let graph = (expected_code == 0).then(|| {
        let exported = Command::cargo_bin("depgraph")
            .unwrap()
            .arg("--store")
            .arg(store)
            .args(["export", "--format", "json"])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&exported).unwrap()
    });
    WorkersScan { report, graph }
}

fn semantic_unit(report: &serde_json::Value) -> &serde_json::Value {
    let units: Vec<&serde_json::Value> = report["analysis"]["units"]
        .as_array()
        .expect("analysis units")
        .iter()
        .filter(|unit| unit["stage"] == "semantic")
        .collect();
    assert_eq!(units.len(), 1, "{report:#}");
    units[0]
}

/// The scan result a cached run must reproduce: everything except the
/// scan id, cache telemetry and per-unit timing and reuse.
fn assert_matches_uncached(cached: &WorkersScan, uncached: &WorkersScan, context: &str) {
    for field in [
        "status",
        "exit_code",
        "coverage",
        "diagnostics",
        "analysis_coverage",
    ] {
        assert_eq!(
            cached.report[field], uncached.report[field],
            "{context}: {field} differs"
        );
    }
    // The policy report names its run's snapshot, which derives from the scan
    // id. A strict scan that fails coverage evaluates no policy.
    let policy = |scan: &WorkersScan| {
        let mut policy = scan.report["policy"].clone();
        match policy.as_object_mut() {
            Some(report) => assert!(
                report.remove("snapshot_id").is_some(),
                "{context}: policy has no snapshot_id"
            ),
            None => assert!(
                policy.is_null() && scan.report["exit_code"] != 0,
                "{context}: a successful scan has no policy report"
            ),
        }
        policy
    };
    assert_eq!(
        policy(cached),
        policy(uncached),
        "{context}: policy differs"
    );
    assert_eq!(cached.graph, uncached.graph, "{context}: graph differs");
    // Units are reported in plan order, which does not depend on the cache.
    let diagnoses = |scan: &WorkersScan| -> Vec<(serde_json::Value, serde_json::Value)> {
        scan.report["analysis"]["units"]
            .as_array()
            .expect("analysis units")
            .iter()
            .map(|unit| {
                let diagnosis = &unit["diagnosis"];
                (
                    unit["unit_id"].clone(),
                    serde_json::json!([
                        diagnosis["worker"],
                        diagnosis["examples"],
                        diagnosis["unknown_dependencies"]
                    ]),
                )
            })
            .collect()
    };
    assert_eq!(
        diagnoses(cached),
        diagnoses(uncached),
        "{context}: unit diagnoses differ"
    );
}

const WORKERS_PNPM_LOCK: &str = "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n      hono:\n        specifier: 4.6.0\n        version: 4.6.0\n\npackages:\n\n  hono@4.6.0:\n    resolution: {integrity: sha512-aaaa}\n    engines: {node: '>=16.0.0'}\n\nsnapshots:\n\n  hono@4.6.0: {}\n";

/// The Workers fixture plus an npm dependency pinned by a pnpm lockfile.
fn write_pnpm_workers_project(root: &Path) {
    write_cloudflare_workers_project(root);
    fs::write(
        root.join("package.json"),
        r#"{"name":"cf-worker-e2e","version":"0.1.0","private":true,"dependencies":{"hono":"4.6.0"}}"#,
    )
    .unwrap();
    fs::write(root.join("pnpm-lock.yaml"), WORKERS_PNPM_LOCK).unwrap();
    fs::write(
        root.join("src/app.ts"),
        "import { Hono } from \"hono\";\nexport const app = new Hono();\n",
    )
    .unwrap();
}

fn unit_reuse(report: &serde_json::Value) -> Vec<(String, bool)> {
    let mut units: Vec<(String, bool)> = report["analysis"]["units"]
        .as_array()
        .expect("analysis units")
        .iter()
        .map(|unit| {
            (
                unit["stage"].as_str().expect("unit stage").to_owned(),
                unit["reused"].as_bool().expect("unit reuse"),
            )
        })
        .collect();
    units.sort();
    units
}

fn missing_module_specifiers(report: &serde_json::Value) -> Vec<String> {
    let mut specifiers: Vec<String> = semantic_unit(report)["diagnosis"]["examples"]
        .as_array()
        .expect("diagnosis examples")
        .iter()
        .filter(|example| example["category"] == "missing_module_declaration")
        .map(|example| example["specifier"].as_str().unwrap().to_owned())
        .collect();
    specifiers.sort();
    specifiers.dedup();
    specifiers
}

fn checkpoint_files(cache: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for store in fs::read_dir(cache.join(".depgraph/analysis-checkpoints-v1")).unwrap() {
        for entry in fs::read_dir(store.unwrap().path()).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Every file left in a checkpoint directory after a scan is one the scan
/// can read back: invalid ones were replaced.
fn assert_checkpoint_files_parse(cache: &Path, context: &str) {
    let files = checkpoint_files(cache);
    assert!(!files.is_empty(), "{context}: no checkpoint files");
    for path in files {
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap())
            .unwrap_or_else(|error| panic!("{context}: {} {error}", path.display()));
        let contract = value["contract"].as_str().unwrap_or_default();
        assert!(
            contract.starts_with("depgraph-") && !contract.ends_with("-v0"),
            "{context}: {} has contract {contract:?}",
            path.display()
        );
    }
}

/// A CI job restores the outer cache (the Store and its checkpoint
/// directory) into a fresh directory before every scan.  Each restored scan
/// must equal a scan without any cache, whatever it reuses.
/// Units of a scan that ran instead of replaying, as `<unit root>:<stage>`.
/// The scan report names units by id only, so the plan maps ids to roots.
fn rerun_units(root: &Path, report: &serde_json::Value) -> std::collections::BTreeSet<String> {
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .args(["scan", root.to_str().unwrap(), "--plan", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let plan: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let roots: std::collections::BTreeMap<&str, &str> = plan["units"]
        .as_array()
        .expect("plan units")
        .iter()
        .map(|unit| {
            (
                unit["id"].as_str().expect("unit id"),
                unit["unit_root"].as_str().expect("unit root"),
            )
        })
        .collect();
    report["analysis"]["units"]
        .as_array()
        .expect("analysis units")
        .iter()
        .filter(|unit| unit["reused"] == false)
        .map(|unit| {
            let id = unit["unit_id"].as_str().expect("unit id");
            let stage = unit["stage"].as_str().expect("unit stage");
            let plan_id = id
                .split_once(&format!(":{stage}:"))
                .map_or(id, |(plan_id, _)| plan_id);
            let unit_root = roots
                .get(plan_id)
                .unwrap_or_else(|| panic!("{id} is not a plan unit: {plan:#}"));
            format!("{unit_root}:{stage}")
        })
        .collect()
}

/// A walk over `node_modules` changes on the real binary: p1 imports p0, both import `hono`.
/// After every step the cached scan equals `--no-cache`, and a unit re-runs
/// exactly when a `node_modules` path it probed changed.
#[test]
fn node_modules_probes_rerun_only_units_whose_probed_paths_changed() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let edit = |path: &str, contents: &str| {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    };
    edit("package.json", r#"{"name":"probes","private":true}"#);
    edit(
        ".depgraph.toml",
        &CLOUDFLARE_WORKERS_POLICY
            .replace("src/index.ts", "packages/p1/src/index.ts")
            .replace("src/util.ts", "packages/p0/src/index.ts"),
    );
    edit("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n");
    edit(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .: {}\n\n  packages/p0:\n    dependencies:\n      hono:\n        specifier: 4.6.0\n        version: 4.6.0\n\n  packages/p1:\n    dependencies:\n      hono:\n        specifier: 4.6.0\n        version: 4.6.0\n      p0:\n        specifier: workspace:*\n        version: link:../p0\n\npackages:\n\n  hono@4.6.0:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n\n  hono@4.6.0: {}\n",
    );
    for (package, dependencies, source) in [
        (
            "p0",
            r#"{"hono":"4.6.0"}"#,
            "import { Hono } from \"hono\";\nexport const app: Hono = new Hono();\n",
        ),
        (
            "p1",
            r#"{"hono":"4.6.0","p0":"workspace:*"}"#,
            "import { app } from \"p0\";\nimport { Hono } from \"hono\";\nexport const apps: Hono[] = [app, new Hono()];\n",
        ),
    ] {
        edit(
            &format!("packages/{package}/package.json"),
            &format!(
                r#"{{"name":"{package}","version":"1.0.0","main":"src/index.ts","types":"src/index.ts","dependencies":{dependencies}}}"#
            ),
        );
        edit(
            &format!("packages/{package}/tsconfig.json"),
            r#"{"compilerOptions":{"target":"ES2022","module":"esnext","moduleResolution":"bundler","strict":true},"include":["src/**/*.ts"]}"#,
        );
        edit(&format!("packages/{package}/src/index.ts"), source);
    }
    let hono = |directory: &str, body: &str| {
        edit(
            &format!("{directory}/package.json"),
            r#"{"name":"hono","version":"4.6.0","types":"index.d.ts"}"#,
        );
        edit(
            &format!("{directory}/index.d.ts"),
            &format!("export declare class Hono {{\n  {body}\n}}\n"),
        );
    };
    hono("node_modules/hono", "constructor();");

    let uncached_dir = tempfile::tempdir().unwrap();
    let mut saved = tempfile::tempdir().unwrap();
    let mut step = 0;
    let mut scan = |context: &str| -> std::collections::BTreeSet<String> {
        step += 1;
        // Every step restores the previous step's cache into a new directory.
        let restored = tempfile::tempdir().unwrap();
        copy_directory(saved.path(), restored.path());
        let cached = workers_scan(
            &worker,
            root.path(),
            &restored.path().join("graph.sqlite"),
            &[],
            0,
        );
        let uncached = workers_scan(
            &worker,
            root.path(),
            &uncached_dir.path().join(format!("uncached-{step}.sqlite")),
            &["--no-cache"],
            0,
        );
        assert_matches_uncached(&cached, &uncached, context);
        saved = restored;
        rerun_units(root.path(), &cached.report)
    };
    let all: std::collections::BTreeSet<String> = [
        "packages/p0:semantic",
        "packages/p0:syntax",
        "packages/p1:semantic",
        "packages/p1:syntax",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let none = std::collections::BTreeSet::new();

    let first = scan("first scan");
    assert!(first.is_superset(&all), "{first:?}");
    assert_eq!(scan("identical input"), none);
    // A package no unit looks up.
    edit(
        "node_modules/unused/package.json",
        r#"{"name":"unused","types":"index.d.ts"}"#,
    );
    edit("node_modules/unused/index.d.ts", "export {};\n");
    assert_eq!(scan("unrelated package installed"), none);
    // A candidate p0 found absent now shadows the hoisted copy.
    hono(
        "packages/p0/node_modules/hono",
        "constructor(options: object);",
    );
    let shadowed = scan("closer copy shadows the hoisted one");
    assert!(
        shadowed.contains("packages/p0:syntax") && shadowed.contains("packages/p0:semantic"),
        "{shadowed:?}"
    );
    fs::remove_dir_all(root.path().join("packages/p0/node_modules")).unwrap();
    assert_eq!(scan("closer copy removed again"), none);
    // Both units read the hoisted declaration.
    hono("node_modules/hono", "constructor(options?: object);");
    let changed = scan("hoisted declaration changed");
    assert!(
        changed.contains("packages/p0:semantic") && changed.contains("packages/p1:semantic"),
        "{changed:?}"
    );
    // A file the declaration re-exports, which no resolver probe reaches
    // directly: only the type checker reads it.
    edit(
        "node_modules/hono/index.d.ts",
        "export { Hono } from \"./inner\";\n",
    );
    edit(
        "node_modules/hono/inner.d.ts",
        "export declare class Hono {\n  constructor(options?: object);\n}\n",
    );
    scan("declaration re-exports another file");
    edit(
        "node_modules/hono/inner.d.ts",
        "export declare class Hono {\n  constructor(name: string);\n}\n",
    );
    let inner = scan("re-exported declaration changed");
    assert!(
        inner.contains("packages/p0:semantic") && inner.contains("packages/p1:semantic"),
        "{inner:?}"
    );
    // Type packages are looked up by name only, never enumerated.
    edit(
        "node_modules/@types/hono/package.json",
        r#"{"name":"@types/hono","version":"4.6.0","types":"index.d.ts"}"#,
    );
    edit(
        "node_modules/@types/hono/index.d.ts",
        "export declare class Hono {\n  constructor(port: number);\n}\n",
    );
    scan("type package added");
    // p1's lookup now stops at a link into a store; p0 never probes it.
    hono(
        "node_modules/.store/hono-b/node_modules/hono",
        "constructor(name: string);",
    );
    fs::create_dir_all(root.path().join("packages/p1/node_modules")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        "../../../node_modules/.store/hono-b/node_modules/hono",
        root.path().join("packages/p1/node_modules/hono"),
    )
    .unwrap();
    let linked = scan("p1 links another copy");
    assert!(linked.contains("packages/p1:semantic"), "{linked:?}");
    assert!(
        !linked.contains("packages/p0:syntax") && !linked.contains("packages/p0:semantic"),
        "{linked:?}"
    );
    // The hoisted copy becomes a link to an ignored directory outside any
    // `node_modules`; the type checker reads its files at their real paths.
    edit(".gitignore", "vendor/\n");
    edit(
        "vendor/hono/package.json",
        r#"{"name":"hono","version":"4.6.0","types":"index.d.ts"}"#,
    );
    edit(
        "vendor/hono/index.d.ts",
        "export { Hono } from \"./inner\";\n",
    );
    edit(
        "vendor/hono/inner.d.ts",
        "export declare class Hono {\n  constructor(name: string);\n}\n",
    );
    fs::remove_dir_all(root.path().join("node_modules/hono")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../vendor/hono", root.path().join("node_modules/hono")).unwrap();
    scan("hoisted copy links to a vendored directory");
    edit(
        "vendor/hono/inner.d.ts",
        "export declare class Hono {\n  constructor(port: number);\n}\n",
    );
    let vendored = scan("vendored declaration changed");
    assert!(vendored.contains("packages/p0:semantic"), "{vendored:?}");
}

#[test]
fn restored_checkpoints_match_uncached_scans_across_input_changes() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    write_pnpm_workers_project(root.path());
    let uncached_dir = tempfile::tempdir().unwrap();
    let mut saved = tempfile::tempdir().unwrap();
    let mut step = 0;
    // `reused` is (syntax, semantic); `rerun` the semantic unit's reasons.
    let mut scan = |worker: &Path,
                    strict: bool,
                    reused: (bool, bool),
                    rerun: &[&str],
                    context: &str|
     -> WorkersScan {
        step += 1;
        let (extra, code): (&[&str], i32) = if strict { (&["--strict"], 1) } else { (&[], 0) };
        // Restore the cache saved by the previous step into a new directory.
        let restored = tempfile::tempdir().unwrap();
        copy_directory(saved.path(), restored.path());
        let cached = workers_scan(
            worker,
            root.path(),
            &restored.path().join("graph.sqlite"),
            extra,
            code,
        );
        let uncached = workers_scan(
            worker,
            root.path(),
            &uncached_dir.path().join(format!("uncached-{step}.sqlite")),
            &[extra, &["--no-cache"]].concat(),
            code,
        );
        assert_matches_uncached(&cached, &uncached, context);
        assert_eq!(
            unit_reuse(&cached.report),
            [
                ("semantic".to_owned(), reused.1),
                ("syntax".to_owned(), reused.0)
            ],
            "{context}: {:#}",
            cached.report["analysis"]
        );
        let diagnosis = &semantic_unit(&cached.report)["diagnosis"];
        let reasons: Vec<&str> = diagnosis["rerun_reasons"]
            .as_array()
            .map(|reasons| {
                reasons
                    .iter()
                    .map(|reason| reason.as_str().unwrap())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(reasons, rerun, "{context}: {diagnosis:#}");
        let checkpoint = if reused.1 {
            "reused-partial"
        } else {
            "stored-partial"
        };
        assert_eq!(
            semantic_unit(&cached.report)["diagnosis"]["checkpoint"],
            checkpoint,
            "{context}"
        );
        saved = restored;
        cached
    };
    let edit = |path: &str, contents: &str| {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    };

    let first = scan(
        &worker,
        false,
        (false, false),
        &["no-previous-checkpoint"],
        "first scan",
    );
    let report = &first.report;
    assert_eq!(report["analysis_coverage"]["semantic_complete_units"], 0);
    assert_eq!(report["policy"]["summary"]["warnings"], 1, "{report:#}");
    let diagnosis = &semantic_unit(report)["diagnosis"];
    assert_eq!(diagnosis["unknown_dependencies"], 0, "{diagnosis:#}");
    assert_eq!(diagnosis["worker"]["semantic_complete"], false);
    assert_eq!(
        diagnosis["worker"]["missing_module_declarations"], 5,
        "{diagnosis:#}"
    );
    assert_eq!(
        missing_module_specifiers(report),
        ["cloudflare:workers", "hono"],
        "{diagnosis:#}"
    );
    // The runtime boundary is one external package node; no import edge
    // reaches a declaration file.
    let graph = first.graph.as_ref().expect("exported graph");
    let nodes = graph["nodes"].as_array().expect("graph nodes");
    let runtime_ids: Vec<&str> = nodes
        .iter()
        .filter(|node| node["locator"] == "package://cloudflare:workers")
        .map(|node| node["id"].as_str().unwrap())
        .collect();
    assert_eq!(runtime_ids.len(), 1, "{graph:#}");
    let declaration_ids: Vec<&str> = nodes
        .iter()
        .filter(|node| {
            node["locator"]
                .as_str()
                .unwrap_or_default()
                .ends_with(".d.ts")
        })
        .map(|node| node["id"].as_str().unwrap())
        .collect();
    let edges = graph["edges"].as_array().expect("graph edges");
    let runtime_edges: Vec<&serde_json::Value> = edges
        .iter()
        .filter(|edge| edge["target"] == runtime_ids[0])
        .collect();
    assert_eq!(runtime_edges.len(), 4, "{graph:#}");
    for edge in &runtime_edges {
        assert_eq!(edge["resolution_status"], "external", "{edge:#}");
        assert_eq!(edge["precision"], "exact", "{edge:#}");
    }
    assert!(
        edges
            .iter()
            .all(|edge| !declaration_ids.contains(&edge["target"].as_str().unwrap())),
        "{graph:#}"
    );

    scan(&worker, false, (true, true), &[], "identical input");
    scan(&worker, true, (true, true), &[], "identical input, strict");

    edit("src/extra.ts", "export const extra = 2;\n");
    scan(
        &worker,
        false,
        (false, false),
        &["sources"],
        "one Web file changed",
    );

    // An entry no import reads: the syntax unit runs to project the semantic
    // unit's lockfile reads over the new lockfile, and the projection is
    // unchanged, so the semantic checkpoint is reused.
    let unrelated = WORKERS_PNPM_LOCK
        .replace(
            "\nsnapshots:\n",
            "  is-number@7.0.0:\n    resolution: {integrity: sha512-cccc}\n\nsnapshots:\n",
        )
        .replace(
            "  hono@4.6.0: {}\n",
            "  hono@4.6.0: {}\n\n  is-number@7.0.0: {}\n",
        );
    edit("pnpm-lock.yaml", &unrelated);
    scan(
        &worker,
        false,
        (false, true),
        &[],
        "unrelated lockfile update",
    );

    // A lockfile the parser rejects binds the semantic checkpoint to every
    // fact, so even an entry no import reads invalidates it.
    let invalid = unrelated.replace("lockfileVersion: '9.0'\n", "");
    edit("pnpm-lock.yaml", &invalid);
    scan(
        &worker,
        false,
        (false, false),
        &["lockfiles", "lockfile-reads"],
        "invalid lockfile",
    );
    edit(
        "pnpm-lock.yaml",
        &invalid
            .replace(
                "  is-number@7.0.0:\n    resolution: {integrity: sha512-cccc}\n",
                "",
            )
            .replace("\n  is-number@7.0.0: {}\n", "\n"),
    );
    scan(
        &worker,
        false,
        (false, false),
        &["lockfiles", "lockfile-reads"],
        "unrelated update of an invalid lockfile",
    );
    edit("pnpm-lock.yaml", &unrelated);
    scan(&worker, false, (true, true), &[], "valid lockfile restored");
    // The analysis reads which version an import resolves to, not its
    // integrity: the semantic checkpoint stays valid.
    edit(
        "pnpm-lock.yaml",
        &unrelated.replace("sha512-aaaa", "sha512-bbbb"),
    );
    scan(
        &worker,
        false,
        (false, true),
        &[],
        "integrity of a resolved package changed",
    );
    edit("pnpm-lock.yaml", &unrelated);

    edit("pnpm-lock.yaml", &unrelated.replace("4.6.0", "4.6.1"));
    edit(
        "package.json",
        r#"{"name":"cf-worker-e2e","version":"0.1.0","private":true,"dependencies":{"hono":"4.6.1"}}"#,
    );
    scan(
        &worker,
        false,
        (false, false),
        &["lockfiles", "manifests", "execution", "lockfile-reads"],
        "related dependency update",
    );

    // A declaration that did not exist before changes what TypeScript sees.
    edit(
        "node_modules/hono/package.json",
        r#"{"name":"hono","version":"4.6.1","types":"index.d.ts"}"#,
    );
    edit(
        "node_modules/hono/index.d.ts",
        "export declare class Hono {\n  constructor();\n}\n",
    );
    let declared = scan(
        &worker,
        false,
        (false, false),
        &["declarations"],
        "type declaration added",
    );
    assert_eq!(
        missing_module_specifiers(&declared.report),
        ["cloudflare:workers"],
        "{:#}",
        declared.report["analysis"]
    );
    fs::remove_dir_all(root.path().join("node_modules")).unwrap();
    // The inputs equal the "related dependency update" scan again, whose
    // checkpoint is addressed by content.
    let removed = scan(
        &worker,
        false,
        (true, true),
        &[],
        "type declaration removed",
    );
    assert_eq!(
        missing_module_specifiers(&removed.report),
        ["cloudflare:workers", "hono"]
    );

    fs::remove_file(root.path().join("src/extra.ts")).unwrap();
    scan(
        &worker,
        false,
        (false, false),
        &["sources", "execution"],
        "file deletion",
    );

    edit(
        "tsconfig.json",
        r#"{"compilerOptions":{"target":"ES2022","module":"esnext","moduleResolution":"bundler","strict":false},"include":["src/**/*.ts"]}"#,
    );
    scan(
        &worker,
        false,
        (false, false),
        &["configs"],
        "tsconfig change",
    );

    edit(
        ".depgraph.toml",
        &CLOUDFLARE_WORKERS_POLICY.replace(
            "[[policy.rules]]",
            "[scan]\nmax_concurrent_units = 1\n\n[[policy.rules]]",
        ),
    );
    scan(
        &worker,
        false,
        (false, false),
        &["configs", "execution"],
        "depgraph config change",
    );

    // A different worker artifact is a different analyzer version. The bundle
    // loads its siblings, so the whole build directory is copied.
    let other_dist = uncached_dir.path().join("worker-dist");
    copy_directory(worker.parent().unwrap(), &other_dist);
    let other_worker = other_dist.join("worker.mjs");
    let mut bundle = fs::read(&other_worker).unwrap();
    bundle.extend_from_slice(b"\n// analyzer version change\n");
    fs::write(&other_worker, bundle).unwrap();
    scan(
        &other_worker,
        false,
        (false, false),
        &["execution"],
        "worker version change",
    );
    assert_checkpoint_files_parse(saved.path(), "after the input changes");
}

/// Only pnpm lockfiles are bound by the facts the analysis read: an entry no
/// import reads in an npm lockfile still invalidates the semantic unit.
#[test]
fn npm_lockfile_updates_rerun_the_semantic_unit() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    write_pnpm_workers_project(root.path());
    fs::remove_file(root.path().join("pnpm-lock.yaml")).unwrap();
    let lock = |extra: &str| {
        format!(
            r#"{{"name":"cf-worker-e2e","version":"0.1.0","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"cf-worker-e2e","version":"0.1.0","dependencies":{{"hono":"4.6.0"}}}},"node_modules/hono":{{"version":"4.6.0","integrity":"sha512-aaaa"}}{extra}}}}}"#
        )
    };
    fs::write(root.path().join("package-lock.json"), lock("")).unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.sqlite");
    workers_scan(&worker, root.path(), &store, &[], 0);
    fs::write(
        root.path().join("package-lock.json"),
        lock(r#","node_modules/is-number":{"version":"7.0.0","integrity":"sha512-cccc"}"#),
    )
    .unwrap();
    let cached = workers_scan(&worker, root.path(), &store, &[], 0);
    let uncached = workers_scan(
        &worker,
        root.path(),
        &cache.path().join("uncached.sqlite"),
        &["--no-cache"],
        0,
    );
    assert_matches_uncached(&cached, &uncached, "npm lockfile update");
    assert_eq!(
        unit_reuse(&cached.report),
        [("semantic".to_owned(), false), ("syntax".to_owned(), false)],
        "{:#}",
        cached.report["analysis"]
    );
    assert_eq!(
        semantic_unit(&cached.report)["diagnosis"]["rerun_reasons"],
        serde_json::json!(["lockfiles"]),
        "{:#}",
        cached.report["analysis"]
    );
}

/// With `DEPGRAPH_VERIFY_CHECKPOINTS=1` a checkpoint hit runs anyway: the
/// scan uses the fresh output and reports whether the stored one equals it.
#[test]
fn verified_checkpoints_report_whether_a_fresh_run_agrees() {
    use sha2::{Digest, Sha256};

    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    write_pnpm_workers_project(root.path());
    // Node.js のバージョン警告に依存せず、両段階に設定を実行しなかった診断を残す。
    fs::write(root.path().join("vite.config.js"), "export default {};\n").unwrap();
    // The worker probes `node_modules`; it exists before the first scan so
    // only the package added below changes.
    fs::create_dir_all(root.path().join("node_modules")).unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.sqlite");
    let verify = [("DEPGRAPH_VERIFY_CHECKPOINTS", "1")];
    workers_scan(&worker, root.path(), &store, &[], 0);
    let uncached = workers_scan(
        &worker,
        root.path(),
        &cache.path().join("uncached.sqlite"),
        &["--no-cache"],
        0,
    );
    let dispositions = |scan: &WorkersScan| -> Vec<(String, String)> {
        scan.report["analysis"]["units"]
            .as_array()
            .expect("analysis units")
            .iter()
            .map(|unit| {
                assert_eq!(unit["reused"], false, "{unit:#}");
                (
                    unit["stage"].as_str().unwrap().to_owned(),
                    unit["diagnosis"]["checkpoint"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let verified = workers_scan_with_env(&worker, root.path(), &store, &[], 0, &verify);
    assert_matches_uncached(&verified, &uncached, "verified scan");
    assert_eq!(
        dispositions(&verified),
        [
            ("syntax".to_owned(), "verified-equal".to_owned()),
            ("semantic".to_owned(), "verified-equal".to_owned())
        ]
    );

    // A package no import reads: the checkpoints are hits whose context echo
    // differs from a fresh run's, and the comparison ignores the echo.
    fs::create_dir(root.path().join("node_modules/unused")).unwrap();
    fs::write(
        root.path().join("node_modules/unused/package.json"),
        r#"{"name":"unused"}"#,
    )
    .unwrap();
    let unrelated = workers_scan_with_env(&worker, root.path(), &store, &[], 0, &verify);
    assert_eq!(
        dispositions(&unrelated),
        [
            ("syntax".to_owned(), "verified-equal".to_owned()),
            ("semantic".to_owned(), "verified-equal".to_owned())
        ]
    );
    let uncached = workers_scan(
        &worker,
        root.path(),
        &cache.path().join("uncached-unrelated.sqlite"),
        &["--no-cache"],
        0,
    );
    assert_matches_uncached(&unrelated, &uncached, "unrelated package verified");

    // Stale checkpoints: their diagnostic text no longer matches the analyzer.
    let mut tampered = 0;
    for path in checkpoint_files(cache.path()) {
        let mut checkpoint: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let Some(events) = checkpoint["events"].as_array_mut() else {
            continue;
        };
        let Some(message) = events
            .iter_mut()
            .find(|event| event["event"] == "diagnostic")
            .and_then(|event| event["diagnostic"]["message"].as_str().map(str::to_owned))
        else {
            continue;
        };
        for event in events.iter_mut() {
            if event["diagnostic"]["message"] == message.as_str() {
                event["diagnostic"]["message"] = format!("{message} (stale)").into();
            }
        }
        let digest = Sha256::digest(serde_json::to_vec(&checkpoint["events"]).unwrap());
        checkpoint["payload_digest"] = format!("{digest:x}").into();
        fs::write(&path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
        tampered += 1;
    }
    assert_eq!(tampered, 2, "both checkpoints have a diagnostic");
    let detected = workers_scan_with_env(&worker, root.path(), &store, &[], 0, &verify);
    assert_matches_uncached(&detected, &uncached, "stale checkpoint verified");
    assert_eq!(
        dispositions(&detected),
        [
            ("syntax".to_owned(), "verified-differs".to_owned()),
            ("semantic".to_owned(), "verified-differs".to_owned())
        ]
    );
}

/// Damaged or incompatible checkpoint files are a cache miss, are replaced,
/// and never change the scan result.
#[test]
fn damaged_checkpoints_are_discarded_and_rescanned() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    write_pnpm_workers_project(root.path());
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.sqlite");
    let first = workers_scan(&worker, root.path(), &store, &[], 0);
    let uncached = workers_scan(
        &worker,
        root.path(),
        &cache.path().join("uncached.sqlite"),
        &["--no-cache"],
        0,
    );
    assert_matches_uncached(&first, &uncached, "first scan");
    let checkpoints = checkpoint_files(cache.path())
        .into_iter()
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            !["unit-key-", "lockfile-reads-", "node-modules-probes-"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        })
        .count();
    assert_eq!(checkpoints, 2);

    type Damage = fn(&[u8]) -> Vec<u8>;
    let damages: [(&str, Damage); 5] = [
        ("garbage", |_| b"not a checkpoint".to_vec()),
        ("truncated", |bytes| bytes[..bytes.len() / 2].to_vec()),
        ("empty", |_| Vec::new()),
        ("incompatible contract", |bytes| {
            let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let contract = value["contract"].as_str().unwrap().replace("-v1", "-v0");
            value["contract"] = serde_json::Value::String(contract);
            serde_json::to_vec(&value).unwrap()
        }),
        ("tampered key", |bytes| {
            let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            value["key"]["unit_id"] = serde_json::Value::String("web:elsewhere".into());
            serde_json::to_vec(&value).unwrap()
        }),
    ];
    for (name, damage) in damages {
        for path in checkpoint_files(cache.path()) {
            let bytes = fs::read(&path).unwrap();
            fs::write(&path, damage(&bytes)).unwrap();
        }
        let damaged = workers_scan(&worker, root.path(), &store, &[], 0);
        assert_matches_uncached(&damaged, &uncached, name);
        assert_eq!(
            unit_reuse(&damaged.report),
            [("semantic".to_owned(), false), ("syntax".to_owned(), false)],
            "{name}: {:#}",
            damaged.report["analysis"]
        );
        assert_checkpoint_files_parse(cache.path(), name);
        // The rewritten checkpoints are reusable again.
        let healed = workers_scan(&worker, root.path(), &store, &[], 0);
        assert_matches_uncached(&healed, &uncached, name);
        assert_eq!(
            unit_reuse(&healed.report),
            [("semantic".to_owned(), true), ("syntax".to_owned(), true)],
            "{name} healed: {:#}",
            healed.report["analysis"]
        );
    }
}

/// With a `paths` alias to a declaration file, the plan has no unknown
/// references, the unit is semantic-complete and both stages are reused.
/// Value imports reach the runtime boundary; only type-only imports reach the
/// declaration file.
#[test]
fn cloudflare_workers_declaration_path_alias_is_complete_and_reused() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    write_cloudflare_workers_project(root.path());
    fs::create_dir_all(root.path().join("types")).unwrap();
    fs::write(
        root.path().join("types/cloudflare-workers.d.ts"),
        "export interface ExecutionContext { waitUntil(promise: Promise<unknown>): void }\nexport interface DurableObjectState { id: string }\nexport declare abstract class WorkerEntrypoint { protected ctx: ExecutionContext }\nexport declare abstract class DurableObject { constructor(state: DurableObjectState) }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"target":"ES2022","module":"esnext","moduleResolution":"bundler","strict":true,"paths":{"cloudflare:workers":["./types/cloudflare-workers.d.ts"]}},"include":["src/**/*.ts","types/**/*.d.ts"]}"#,
    )
    .unwrap();
    let store = cache.path().join("graph.sqlite");
    let first = workers_scan(&worker, root.path(), &store, &["--strict"], 0);
    assert_eq!(
        first.report["analysis_coverage"]["semantic_complete_units"], 1,
        "{:#}",
        first.report["analysis"]
    );
    let diagnosis = &semantic_unit(&first.report)["diagnosis"];
    assert_eq!(diagnosis["unknown_dependencies"], 0, "{diagnosis:#}");
    assert_eq!(diagnosis["checkpoint"], "stored-complete", "{diagnosis:#}");
    assert_eq!(
        diagnosis["worker"]["missing_module_declarations"], 0,
        "{diagnosis:#}"
    );

    let graph = first.graph.as_ref().expect("exported graph");
    let locators: std::collections::BTreeMap<&str, &str> = graph["nodes"]
        .as_array()
        .expect("graph nodes")
        .iter()
        .map(|node| {
            (
                node["id"].as_str().unwrap(),
                node["locator"].as_str().unwrap(),
            )
        })
        .collect();
    let mut imports: Vec<(&str, &str, &str)> = graph["edges"]
        .as_array()
        .expect("graph edges")
        .iter()
        .filter(|edge| edge["kind"] == "imports")
        .map(|edge| {
            (
                locators[edge["source"].as_str().unwrap()],
                locators[edge["target"].as_str().unwrap()],
                edge["resolution_status"].as_str().unwrap(),
            )
        })
        // Semantic symbol and type edges are checked by the worker tests.
        .filter(|(_, target, _)| {
            (target.starts_with("file://") || target.starts_with("package://"))
                && *target != "file://src/util.ts"
        })
        .collect();
    imports.sort_unstable();
    assert_eq!(
        imports,
        [
            (
                "file://src/index.ts",
                "file://types/cloudflare-workers.d.ts",
                "resolved"
            ),
            (
                "file://src/index.ts",
                "package://cloudflare:workers",
                "external"
            ),
            (
                "file://src/util.ts",
                "file://types/cloudflare-workers.d.ts",
                "resolved"
            ),
            (
                "file://src/util.ts",
                "package://cloudflare:workers",
                "external"
            ),
        ],
        "{graph:#}"
    );

    let rescan = workers_scan(&worker, root.path(), &store, &["--strict"], 0);
    let uncached = workers_scan(
        &worker,
        root.path(),
        &cache.path().join("uncached.sqlite"),
        &["--strict", "--no-cache"],
        0,
    );
    assert_matches_uncached(&rescan, &uncached, "declaration path alias rescan");
    assert_eq!(
        unit_reuse(&rescan.report),
        [("semantic".to_owned(), true), ("syntax".to_owned(), true)],
        "{:#}",
        rescan.report["analysis"]
    );
    assert_eq!(
        semantic_unit(&rescan.report)["diagnosis"]["checkpoint"],
        "reused-complete"
    );
}

/// `scan --plan` lists each unit's unknown specifiers with the file that
/// references them, and `scan` adds the worker's facts and checkpoint outcome.
/// Lookalikes of `cloudflare:workers` stay unknown.
#[test]
fn scan_text_reports_unit_reasons_and_examples() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    write_cloudflare_workers_project(root.path());
    fs::write(
        root.path().join("src/typo.ts"),
        "import { DurableObject } from \"cloudflare:worker\";\nimport { env } from \"workerd:workers\";\nexport { DurableObject, env };\n",
    )
    .unwrap();
    let store = cache.path().join("graph.sqlite");
    let text = |worker: Option<&Path>, extra: &[&str]| -> String {
        let mut command = Command::cargo_bin("depgraph").unwrap();
        if let Some(worker) = worker {
            command.env("DEPGRAPH_WEB_WORKER", worker);
        }
        let output = command
            .arg("--store")
            .arg(&store)
            .args(["scan", root.path().to_str().unwrap()])
            .args(extra)
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        String::from_utf8(output).unwrap()
    };
    let plan = text(None, &["--plan"]);
    for expected in [
        "  unknown dependencies: 2\n",
        "  unknown_dependency: cloudflare:worker (src/typo.ts)\n",
        "  unknown_dependency: workerd:workers (src/typo.ts)\n",
    ] {
        assert!(plan.contains(expected), "missing {expected:?} in:\n{plan}");
    }
    assert!(!plan.contains("checkpoint"), "{plan}");

    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let scanned = text(Some(&worker), &[]);
    for expected in [
        "reuse semantic: 0/1 units\n",
        "re-run semantic: no-previous-checkpoint 1\n",
        "unknown dependencies 2, unresolved sites ",
        "; checkpoint stored-partial\n",
        "  missing_module_declaration: cloudflare:workers (src/index.ts)\n",
        "  unknown_dependency: cloudflare:worker (src/typo.ts)\n",
    ] {
        assert!(
            scanned.contains(expected),
            "missing {expected:?} in:\n{scanned}"
        );
    }
    let rescanned = text(Some(&worker), &[]);
    for expected in [
        "reuse semantic: 1/1 units\n",
        "; checkpoint reused-partial\n",
    ] {
        assert!(
            rescanned.contains(expected),
            "missing {expected:?} in:\n{rescanned}"
        );
    }
    assert!(!rescanned.contains("re-run "), "{rescanned}");
}

/// Only the batch that holds the routes detects the framework, and only one
/// batch owns a config that can declare virtual routes.
#[test]
fn a_framework_package_split_into_source_batches_joins_into_one_profile() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    for (dependency, route, route_source, config, config_source, routes, reusable) in [
        (
            "next",
            "app/page.tsx",
            "export default function Page() { return null; }\n",
            "next.config.ts",
            "export default {};\n",
            2,
            2,
        ),
        (
            "astro",
            "src/pages/index.astro",
            "<p>home</p>\n",
            "astro.config.ts",
            "export default {};\n",
            2,
            2,
        ),
        (
            "@tanstack/react-router",
            "src/routes/index.tsx",
            "import { createFileRoute } from \"@tanstack/react-router\";\nexport const Route = createFileRoute(\"/\")({});\n",
            "vite.config.ts",
            "export default { virtualRouteConfig: { type: \"root\", children: [{ type: \"route\", path: \"virtual\", file: \"./src/lib/label.ts\" }] } };\n",
            4,
            0,
        ),
        (
            "@tanstack/react-router",
            "src/router.ts",
            "import { createRootRoute } from \"@tanstack/react-router\";\nexport const root = createRootRoute();\nroot.addChildren([]);\n",
            "vite.config.ts",
            "export default {};\n",
            1,
            1,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        let manifest = format!(
            r#"{{"name":"site","private":true,"dependencies":{{"{dependency}":"1.0.0"}}}}"#
        );
        for (path, contents) in [
            ("package.json", manifest.as_str()),
            (config, config_source),
            (route, route_source),
            ("src/lib/label.ts", "export const label = \"a\";\n"),
        ] {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        // Returns the semantic batches, whether the framework is complete, and the graph.
        let scan = |max_unit_source_files: u32| {
            fs::write(
                root.path().join(".depgraph.toml"),
                format!(
                    "schema_version = 1\n[scan]\nmax_unit_source_files = {max_unit_source_files}\n"
                ),
            )
            .unwrap();
            let store = cache.path().join(format!("{max_unit_source_files}.sqlite"));
            let scan = workers_scan(&worker, root.path(), &store, &["--no-cache"], 0);
            let batches = scan.report["analysis"]["units"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|unit| unit["stage"] == "semantic")
                .count();
            let graph = scan.graph.unwrap();
            let ids = ["nodes", "edges"].map(|records| {
                graph[records]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|record| record["id"].as_str().unwrap().to_owned())
                    .collect::<std::collections::BTreeSet<_>>()
            });
            let framework_complete = !scan.report["coverage"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("framework_semantic_incomplete"));
            let route_nodes = graph["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|node| node["kind"] == "route")
                .count();
            assert_eq!(route_nodes, routes, "{dependency}");
            (batches, framework_complete, ids)
        };
        let (whole_batches, whole_complete, whole_graph) = scan(100);
        let (split_batches, split_complete, split_graph) = scan(1);
        assert_eq!((whole_batches, split_batches), (1, 2), "{dependency}");
        // The Router package is not installed, so its scan is never complete.
        assert_eq!(whole_complete, dependency != "@tanstack/react-router");
        assert!(!split_complete, "{dependency}");
        assert_eq!(split_graph, whole_graph, "{dependency}");

        // The gap that the split itself causes does not re-run a batch, but the
        // missing Router package re-runs the batches that use it.
        let rescan = || {
            workers_scan(
                &worker,
                root.path(),
                &cache.path().join("rescan.sqlite"),
                &[],
                0,
            )
            .report
        };
        rescan();
        let reused = rescan()["analysis"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|unit| unit["stage"] == "semantic" && unit["reused"] == true)
            .count();
        assert_eq!(reused, reusable, "{dependency}");
    }
}

/// A file system error other than absence can hide a package that exists, so
/// the semantic result of that run is not stored even when its incompleteness
/// would otherwise be reusable.
#[cfg(unix)]
#[test]
fn a_semantic_run_with_a_file_system_error_is_not_stored() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("package.json"),
        r#"{"name":"a","private":true,"dependencies":{"hono":"4.6.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      hono:\n        specifier: 4.6.0\n        version: 4.6.0\n",
    )
    .unwrap();
    fs::write(
        root.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"strict":true,"module":"esnext","moduleResolution":"bundler"},"include":["src/**/*.ts"]}"#,
    )
    .unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/index.ts"),
        "import { Hono } from \"hono\";\nexport const app = new Hono();\n",
    )
    .unwrap();
    // Resolving the package fails with ELOOP, not with absence.
    fs::create_dir_all(root.path().join("node_modules")).unwrap();
    std::os::unix::fs::symlink("hono", root.path().join("node_modules/hono")).unwrap();
    let store = cache.path().join("graph.sqlite");
    let first = workers_scan(&worker, root.path(), &store, &[], 0);
    assert_eq!(
        semantic_unit(&first.report)["diagnosis"]["checkpoint"],
        "not-stored:lockfile-witness-missing",
        "{:#}",
        first.report["analysis"]
    );
    let second = workers_scan(&worker, root.path(), &store, &[], 0);
    assert_eq!(
        unit_reuse(&second.report),
        [("semantic".to_owned(), false), ("syntax".to_owned(), true)],
        "{:#}",
        second.report["analysis"]
    );
}

/// `(kind, reason)` of every dependency finding in the current snapshot.
fn dependency_findings(store: &Path) -> std::collections::BTreeSet<(String, String)> {
    let output = Command::cargo_bin("depgraph")
        .unwrap()
        .arg("--store")
        .arg(store)
        .args(["cleanup", "--json"])
        .args(["--kind", "unused-dependency"])
        .args(["--kind", "test-only-dependency"])
        .args(["--kind", "manifest-mismatch"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let listed: serde_json::Value = serde_json::from_slice(&output).unwrap();
    listed["items"]
        .as_array()
        .expect("health items")
        .iter()
        .map(|item| {
            let text = |key: &str| item[key].as_str().unwrap().to_owned();
            (text("kind"), text("reason"))
        })
        .collect()
}

/// The Web worker records no site for `devDependencies`, so their absence from
/// the graph is not a finding.
#[test]
fn web_dev_dependencies_are_not_dependency_findings() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let manifest = root.path().join("package.json");
    fs::write(
        &manifest,
        r#"{"name":"app","version":"1.0.0","dependencies":{"idle":"1.0.0"},"devDependencies":{"used-tool":"1.0.0","idle-tool":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(root.path().join("index.test.ts"), "import \"used-tool\";\n").unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.sqlite");
    workers_scan(&worker, root.path(), &store, &[], 0);
    let finding = |kind: &str, reason: &str| (kind.to_owned(), reason.to_owned());
    let unused_idle = finding(
        "unused-dependency",
        "declared dependency has no graph usage edges: idle",
    );
    assert_eq!(
        dependency_findings(&store),
        [unused_idle.clone()].into_iter().collect()
    );

    // The snapshot still holds `idle` as a production dependency, and never held
    // `added`.
    fs::write(
        &manifest,
        r#"{"name":"app","version":"1.0.0","dependencies":{"added":"1.0.0"},"devDependencies":{"idle":"1.0.0"}}"#,
    )
    .unwrap();
    assert_eq!(
        dependency_findings(&store),
        [
            unused_idle,
            finding(
                "manifest-mismatch",
                "graph dependency site is absent from the request-fixed manifest: idle",
            ),
            finding(
                "manifest-mismatch",
                "manifest package.json declares added but the snapshot has no matching site",
            ),
        ]
        .into_iter()
        .collect()
    );
}

/// The import of a workspace dependency resolves to a file of the package, or to
/// nothing before the package is built. A computed import names no package.
#[test]
fn web_workspace_dependencies_are_used_by_the_imports_that_name_them() {
    let Some(worker) = web_worker_for_e2e() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    for (path, content) in [
        ("package.json", r#"{"name":"root","private":true}"#),
        ("pnpm-workspace.yaml", "packages:\n  - '*'\n"),
        (
            "app/package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"@demo/shared":"workspace:*","unbuilt":"workspace:*","idle":"workspace:*"}}"#,
        ),
        (
            "app/index.ts",
            "import { value } from \"@demo/shared\";\nimport \"unbuilt\";\nexport const load = (idle: string) => [value, import(idle)];\n",
        ),
        (
            "shared/package.json",
            r#"{"name":"@demo/shared","version":"1.0.0","main":"index.ts"}"#,
        ),
        ("shared/index.ts", "export const value = 1;\n"),
        (
            "unbuilt/package.json",
            r#"{"name":"unbuilt","version":"1.0.0","main":"dist/index.js"}"#,
        ),
        (
            "idle/package.json",
            r#"{"name":"idle","version":"1.0.0","main":"index.ts"}"#,
        ),
        ("idle/index.ts", "export const idle = 1;\n"),
    ] {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    let cache = tempfile::tempdir().unwrap();
    let store = cache.path().join("graph.sqlite");
    workers_scan(&worker, root.path(), &store, &[], 0);
    assert_eq!(
        dependency_findings(&store),
        [(
            "unused-dependency".to_owned(),
            "declared dependency has no graph usage edges: idle".to_owned(),
        )]
        .into_iter()
        .collect()
    );
}
