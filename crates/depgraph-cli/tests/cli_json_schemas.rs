use serde_json::{Value, json};

const SCAN: &str = include_str!("../../../schemas/depgraph-cli-scan-v1.schema.json");
const IMPACT: &str = include_str!("../../../schemas/depgraph-cli-impact-v1.schema.json");
const WHY: &str = include_str!("../../../schemas/depgraph-cli-why-v1.schema.json");

// この 3 契約で使うキーワードだけを評価する。未対応の制約を黙って無視しない。
fn validate(root: &Value, schema: &Value, value: &Value) -> Result<(), String> {
    if let Some(allowed) = schema.as_bool() {
        return allowed.then_some(()).ok_or_else(|| "禁止された値".into());
    }
    for (key, rule) in schema.as_object().unwrap() {
        let matches_type = |kind: &Value| match kind.as_str().unwrap() {
            "null" => value.is_null(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "integer" => value.is_i64() || value.is_u64(),
            "array" => value.is_array(),
            "object" => value.is_object(),
            other => panic!("未対応の型 {other}"),
        };
        let valid = match key.as_str() {
            "$schema" | "$id" | "$defs" | "title" | "description" => true,
            "$ref" => {
                let pointer = rule.as_str().unwrap().strip_prefix('#').unwrap();
                validate(root, root.pointer(pointer).unwrap(), value)?;
                true
            }
            "oneOf" => {
                let results: Vec<_> = rule
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|branch| validate(root, branch, value))
                    .collect();
                if results.iter().filter(|r| r.is_ok()).count() != 1 {
                    return Err(format!("oneOf: {results:?}"));
                }
                true
            }
            "const" => value == rule,
            "enum" => rule.as_array().unwrap().contains(value),
            "type" => match rule {
                Value::Array(types) => types.iter().any(matches_type),
                _ => matches_type(rule),
            },
            "minimum" => {
                !value.is_number() || value.as_u64().is_some_and(|v| v >= rule.as_u64().unwrap())
            }
            "maximum" => {
                !value.is_number() || value.as_u64().is_some_and(|v| v <= rule.as_u64().unwrap())
            }
            "required" => {
                !value.is_object()
                    || rule
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|field| value.get(field.as_str().unwrap()).is_some())
            }
            "properties" => {
                for (name, property) in rule.as_object().unwrap() {
                    if let Some(child) = value.get(name) {
                        validate(root, property, child).map_err(|e| format!("/{name}{e}"))?;
                    }
                }
                true
            }
            "additionalProperties" => {
                if let Some(fields) = value.as_object() {
                    for (name, child) in fields {
                        if schema["properties"].get(name).is_none() {
                            validate(root, rule, child).map_err(|e| format!("/{name}{e}"))?;
                        }
                    }
                }
                true
            }
            "items" => {
                if let Some(items) = value.as_array() {
                    for (index, item) in items.iter().enumerate() {
                        validate(root, rule, item).map_err(|e| format!("/{index}{e}"))?;
                    }
                }
                true
            }
            other => panic!("未対応のキーワード {other}"),
        };
        if !valid {
            return Err(format!(" {key} {rule} に違反: {value}"));
        }
    }
    Ok(())
}

fn schema(source: &str) -> Value {
    let schema: Value = serde_json::from_str(source).unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    schema
}

#[test]
fn graph_contracts_share_identical_record_definitions() {
    let impact = schema(IMPACT);
    let why = schema(WHY);
    let scan = schema(SCAN);
    for (name, definition) in why["$defs"].as_object().unwrap() {
        assert_eq!(impact["$defs"][name], *definition, "{name}");
    }
    assert_eq!(why["$defs"].as_object().unwrap().len(), 8);
    for name in ["Condition", "AnalysisCoverageSummary"] {
        assert_eq!(scan["$defs"][name], why["$defs"][name]);
    }
}

#[test]
fn scan_api_changes_require_the_entities_for_each_kind() {
    let scan = schema(SCAN);
    let item = &scan["$defs"]["PolicyResult"]["properties"]["api_changes"]["items"];
    let entity = json!({"id":"s", "kind":"symbol", "locator":"pkg::f"});
    for (kind, before, after) in [
        ("added", false, true),
        ("removed", true, false),
        ("changed", true, true),
    ] {
        let mut change = json!({
            "id":"change", "rule_id":"public-api", "kind":kind, "breaking":kind != "added",
            "condition":{"op":"all","conditions":[]},
            "evidence":[{"kind":"source","path":"lib.rs","start_line":1,"start_column":1,
                         "end_line":1,"end_column":2}]
        });
        if kind == "changed" {
            change["changed_fields"] = json!(["signature"]);
        }
        for (field, required) in [("before", before), ("after", after)] {
            if required {
                change[field] = entity.clone();
            }
        }
        validate(&scan, item, &change).unwrap();
        for field in ["before", "after"] {
            let mut invalid = change.clone();
            if invalid.as_object_mut().unwrap().remove(field).is_none() {
                invalid[field] = entity.clone();
            }
            assert!(validate(&scan, item, &invalid).is_err(), "{invalid}");
        }
    }
}

#[test]
fn rejects_missing_unknown_and_invalid_nested_fields() {
    let why = schema(WHY);
    let node = json!({"id":"a","kind":"file","locator":"a","display_name":"a","properties":{"extra":[1,null]}});
    let valid = json!({"schema_version":"1.0","command":"why","scan_id":"s",
        "data":{"from":node,"to":node,"path_found":false,"steps":[]}});
    validate(&why, &why, &valid).unwrap();
    let mut missing = valid.clone();
    missing["data"]["from"]
        .as_object_mut()
        .unwrap()
        .remove("id");
    let mut unknown = valid.clone();
    unknown["data"]["to"]["extra"] = json!(1);
    let mut wrong_type = valid.clone();
    wrong_type["data"]["steps"] = json!({});
    let mut wrong_command = valid;
    wrong_command["command"] = json!("impact");
    for invalid in [missing, unknown, wrong_type, wrong_command] {
        assert!(validate(&why, &why, &invalid).is_err(), "{invalid}");
    }
}

#[cfg(unix)]
mod cli {
    use super::*;
    use assert_cmd::Command;
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};

    const WORKER: &str = "go-worker";

    // 外部ツールチェーンに依存せず、Go ワーカー境界だけを固定する。
    fn worker_events() -> Vec<Value> {
        let evidence = json!([{"kind":"source","extractor":"fixture","extractor_version":"1.0",
            "path":"main.go","start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}}]);
        let coverage = json!({"profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,
            "dependency_sites":1,"resolved":1,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,
            "project_code_executed":false,"completeness":["syntax-complete"],"reasons":[]});
        let node = |id: &str, path: &str| {
            json!({
                "event":"node_upsert",
                "node":{"id":id, "kind":"file", "locator":format!("file://{path}"),
                        "display_name":path, "properties":{"path":path}}
            })
        };
        vec![
            json!({"event":"scan_started","root":"$root","project_code_executed":false,"safe_mode":true}),
            json!({"event":"profile_declared","profile":{"id":"go:test","language":"go","features":[],"environment":{},"properties":{}}}),
            node("file:main", "main.go"),
            node("file:lib", "lib.go"),
            json!({"event":"dependency_site","site":{
                "id":"site:one","source":"file:main","kind":"import","specifier":"./lib",
                "resolution_status":"resolved","target_ids":["file:lib"],"profile_id":"go:test",
                "condition":{"op":"all","conditions":[]},"precision":"exact","evidence":evidence
            }}),
            json!({"event":"edge_upsert","edge":{
                "id":"edge:one","source":"file:main","target":"file:lib","kind":"imports",
                "site_id":"site:one","phase":"source","environment":"host","profile_id":"go:test",
                "condition":{"op":"all","conditions":[]},"resolution_status":"resolved",
                "precision":"exact","generated":false,"evidence":evidence
            }}),
            json!({"event":"file_completed","path":"main.go","discovered_sites":1,
                   "emitted_sites":1,"skipped_sites":0,"skipped":false}),
            json!({"event":"profile_completed","profile_id":"go:test","coverage":coverage}),
            json!({"event":"scan_completed","coverage":coverage}),
        ]
    }

    fn write_worker(cache: &Path, events: Vec<Value>) {
        let path = cache.join(WORKER);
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
        for (index, mut event) in events.into_iter().enumerate() {
            event["protocol_version"] = json!("1.0");
            event["scan_id"] = json!("$scan");
            event["adapter"] = json!("go");
            event["adapter_version"] = json!("0.1.0");
            event["seq"] = json!(index + 1);
            script.push_str(&format!("{event}\n"));
        }
        script.push_str("EVENTS\n");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn depgraph(root: &Path, cache: &Path) -> Command {
        let mut command = Command::cargo_bin("depgraph").unwrap();
        command
            .current_dir(root)
            .env("DEPGRAPH_GO_WORKER", cache.join(WORKER))
            .arg("--store")
            .arg(cache.join("graph.db"));
        command
    }

    #[test]
    fn validates_real_cli_outputs() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        let cache = tempfile::tempdir().unwrap();
        write_worker(cache.path(), worker_events());
        fs::write(
            root.join("go.mod"),
            "module example.test/fixture\n\ngo 1.26.1\n",
        )
        .unwrap();
        fs::write(
            root.join("main.go"),
            "package main\nfunc main() { lib() }\n",
        )
        .unwrap();
        fs::write(root.join("lib.go"), "package main\nfunc lib() {}\n").unwrap();
        let git = |args: &[&str]| {
            Command::new("git")
                .current_dir(root)
                .args(args)
                .assert()
                .code(0);
        };
        git(&["init", "--quiet"]);
        git(&["add", "go.mod", "main.go", "lib.go"]);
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
        fs::write(root.join("lib.go"), "package main\nfunc lib() { return }\n").unwrap();
        fs::write(root.join("untracked.txt"), "unmapped").unwrap();

        let depgraph = || depgraph(root, cache.path());
        let run = |args: &[&str]| -> Value {
            let output = depgraph().args(args).arg("--json").assert().code(0);
            serde_json::from_slice(&output.get_output().stdout).unwrap()
        };
        let scan = run(&["scan", "."]);
        let single = run(&["impact", "id:file:lib"]);
        let filtered = run(&["impact", "file:lib.go", "--exclude-edge-kind", "contains"]);
        let paths = cache.path().join("paths");
        fs::write(&paths, "lib.go\n").unwrap();
        let path_set = run(&[
            "impact",
            "--paths-from",
            paths.to_str().unwrap(),
            "--edge-kind",
            "imports",
        ]);
        let changed = run(&["impact", "--changed", "HEAD"]);
        let combined = run(&["impact", "id:file:main", "--changed", "HEAD"]);
        let why = run(&["why", "id:file:main", "id:file:lib"]);
        // scan_completed を省いた試行から同じ経路を読み出す。
        let mut partial_events = worker_events();
        partial_events.retain(|event| event["event"] != "scan_completed");
        write_worker(cache.path(), partial_events);
        let failed = depgraph()
            .args(["scan", ".", "--no-cache", "--json"])
            .assert()
            .code(3);
        let partial: Value = serde_json::from_slice(&failed.get_output().stdout).unwrap();
        assert_eq!(partial["status"], "partial");
        let attempt = format!("attempt:{}", partial["scan_id"].as_str().unwrap());
        let partial_why = run(&["--scan-id", &attempt, "why", "id:file:main", "id:file:lib"]);
        let partial_impact = run(&["--scan-id", &attempt, "impact", "id:file:lib"]);
        assert_eq!(partial_why["partial"]["analysis_complete"], false);
        assert_eq!(partial_impact["partial"], partial_why["partial"]);
        let mut validated = 0;
        for (source, output) in [
            (SCAN, &scan),
            (IMPACT, &single),
            (IMPACT, &filtered),
            (IMPACT, &path_set),
            (IMPACT, &changed),
            (IMPACT, &combined),
            (WHY, &why),
            (SCAN, &partial),
            (WHY, &partial_why),
            (IMPACT, &partial_impact),
        ] {
            let contract = schema(source);
            validate(&contract, &contract, output).unwrap();
            validated += 1;
            let mut missing = output.clone();
            missing.as_object_mut().unwrap().remove("scan_id");
            assert!(validate(&contract, &contract, &missing).is_err());
            let mut unknown = output.clone();
            unknown["unknown"] = json!(null);
            assert!(validate(&contract, &contract, &unknown).is_err());
        }
        assert_eq!(validated, 10);
        assert_eq!(
            filtered["data"]["filters"]["exclude_edge_kinds"],
            json!(["contains"])
        );
        assert_eq!(
            path_set["data"]["filters"]["edge_kinds"],
            json!(["imports"])
        );
        assert_eq!(
            path_set["data"]["changed_set"]["changes"][0]["sources"],
            json!(["paths"])
        );
        assert_eq!(scan["status"], "completed");
        assert_eq!(single["data"]["root"]["id"], "file:lib");
        assert_eq!(changed["data"]["mode"], "changed_set");
        assert_eq!(changed["data"]["unmapped"].as_array().unwrap().len(), 1);
        assert_eq!(combined["data"]["changed_set"]["requested_ref"], "HEAD");
        assert_eq!(combined["data"]["root"]["id"], "file:main");
        assert_eq!(why["data"]["steps"].as_array().unwrap().len(), 1);
        assert_eq!(
            why["data"]["steps"][0]["evidence"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        for output in [&single, &changed] {
            let steps: usize = output["data"]["impacts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|hit| hit["dependency_path"].as_array().unwrap().len())
                .sum();
            assert_eq!(steps, 1);
        }
        let mut bad_scan = scan;
        bad_scan["status"] = json!("unknown");
        let scan_contract = schema(SCAN);
        assert!(validate(&scan_contract, &scan_contract, &bad_scan).is_err());

        let mut invalid = changed;
        invalid["data"]["changed_set"]["changes"][0]["status"] = json!("unknown");
        let contract = schema(IMPACT);
        assert!(validate(&contract, &contract, &invalid).is_err());
    }

    // どの違反にもならない参照を、scan と policy が同じ内容で示すことを固定する。
    #[test]
    fn scan_and_policy_list_references_that_a_boundary_rule_could_not_evaluate() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        let cache = tempfile::tempdir().unwrap();
        let mut events = worker_events();
        for event in &mut events {
            match event["event"].as_str().unwrap() {
                "node_upsert" if event["node"]["id"] == "file:lib" => {
                    event["node"]["properties"]["package_id"] = json!("package:lib");
                }
                "dependency_site" => {
                    let site = &mut event["site"];
                    site["resolution_status"] = json!("unresolved");
                    site["precision"] = json!("heuristic");
                    site["target_ids"] = json!(["unknown:lib"]);
                    site["reason"] = json!("package_export_target_not_found");
                    site["evidence"][0]["properties"] = json!({"unlocated_targets":{
                        "packages":[{"package_id":"package:lib","missing_paths":["gen/lib.go"]}],
                        "files":[],
                        "complete":true
                    }});
                }
                "edge_upsert" => {
                    let edge = &mut event["edge"];
                    edge["resolution_status"] = json!("unresolved");
                    edge["precision"] = json!("heuristic");
                    edge["target"] = json!("unknown:lib");
                }
                "profile_completed" | "scan_completed" => {
                    event["coverage"]["resolved"] = json!(0);
                    event["coverage"]["unresolved"] = json!(1);
                }
                _ => {}
            }
        }
        for (id, kind, locator, properties) in [
            ("unknown:lib", "unknown_target", "unknown://lib", json!({})),
            (
                "package:lib",
                "package_instance",
                "package://go:lib",
                json!({"workspace_path": "."}),
            ),
        ] {
            events.insert(
                2,
                json!({"event":"node_upsert","node":{"id":id,"kind":kind,"locator":locator,
                    "display_name":"lib","properties":properties}}),
            );
        }
        write_worker(cache.path(), events);
        fs::write(
            root.join("go.mod"),
            "module example.test/fixture\n\ngo 1.26.1\n",
        )
        .unwrap();
        fs::write(root.join("main.go"), "package main\n").unwrap();
        fs::write(root.join("lib.go"), "package main\n").unwrap();
        fs::write(
            root.join(".depgraph.toml"),
            r#"
schema_version = 1
[policy]
schema_version = "1.0"
layers = [{name="app", glob="main.go"}, {name="lib", glob="lib.go"}]
deny = [{id="boundary", from="app", to="lib"}]
"#,
        )
        .unwrap();
        let run = |args: &[&str]| -> String {
            let output = depgraph(root, cache.path()).args(args).assert().code(0);
            String::from_utf8(output.get_output().stdout.clone()).unwrap()
        };

        let scan: Value =
            serde_json::from_str(&run(&["scan", ".", "--fail-on", "info", "--json"])).unwrap();
        let contract = schema(SCAN);
        validate(&contract, &contract, &scan).unwrap();
        assert_eq!(scan["status"], "completed");
        assert_eq!(
            scan["policy"]["summary"],
            json!({"errors":0,"warnings":0,"suppressed":0})
        );
        let references = &scan["policy"]["unevaluated_references"];
        assert_eq!(references.as_array().unwrap().len(), 1);
        let reference = &references[0];
        assert_eq!(reference["rule_id"], "boundary");
        assert_eq!(reference["source"]["locator"], "file://main.go");
        assert_eq!(reference["specifier"], "./lib");
        assert_eq!(reference["reason"], "package_export_target_not_found");
        assert_eq!(reference["target_package"]["locator"], "package://go:lib");
        assert_eq!(reference["missing_paths"], json!(["gen/lib.go"]));

        let policy: Value =
            serde_json::from_str(&run(&["policy", "current", "current", "--json"])).unwrap();
        assert_eq!(
            policy["data"]["result"]["unevaluated_references"],
            *references
        );
        let line = "policy boundary [unevaluated] package_export_target_not_found: \
                    file://main.go:1:1 -> package://go:lib (\"./lib\"; missing [\"gen/lib.go\"])\n";
        for args in [&["scan", "."][..], &["policy", "current", "current"]] {
            let text = run(args);
            assert!(
                text.contains("policy unevaluated references: 1\n"),
                "{text}"
            );
            assert!(text.contains(line), "{text}");
        }
        let markdown = run(&["policy", "current", "current", "--format", "markdown"]);
        assert!(markdown.contains("### 評価できなかった参照"), "{markdown}");
    }
}
