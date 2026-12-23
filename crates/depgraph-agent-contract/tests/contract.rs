use std::num::NonZeroU32;

use depgraph_agent_contract::{
    AcceptedOperationStatus, AgentArgumentReason, AgentBuildOutcome, AgentCapability,
    AgentChangedSince, AgentCompletedSnapshot, AgentCondition, AgentContext,
    AgentCorrelationDifference, AgentCorrelationStatus, AgentCoverage, AgentCurrentSnapshot,
    AgentCycle, AgentCycleLevel, AgentDaemonStatus, AgentDependenciesOutput,
    AgentDependenciesResponse, AgentDependenciesSummaryResponse, AgentDependencyDetail,
    AgentDependencyDirection, AgentDependencyEndpoint, AgentDependencyPath,
    AgentDependencyPathsResponse, AgentEdge, AgentEdgeCommon, AgentEdgeDetail, AgentEdgeSummary,
    AgentEdgesOutput, AgentEdgesSummaryResponse, AgentError, AgentErrorCategory, AgentErrorCode,
    AgentErrorDetails, AgentEvidence, AgentEvidenceKind, AgentExportOutcome,
    AgentGraphExportFormat, AgentGraphExportResponse, AgentImpact, AgentImpactResponse,
    AgentImportBindingKind, AgentImportEvidence, AgentImportSpecifier, AgentLocator,
    AgentNamedSnapshot, AgentNode, AgentNodeSummary, AgentOperation, AgentOperationStatus,
    AgentPathResponse, AgentPathStep, AgentPhase, AgentPolicyAnnotation, AgentPolicyApiChange,
    AgentPolicyEvaluationResponse, AgentPolicyViolation, AgentPrecision, AgentQueryArgument,
    AgentQueryFailureClass, AgentQueryRow, AgentRemediation, AgentRepositoryIds,
    AgentRepositoryInitOutcome, AgentRepositoryList, AgentRepositorySummary, AgentResolutionStatus,
    AgentResourceLimit, AgentRuntimeOutcome, AgentRuntimeValidationResponse, AgentScanOutcome,
    AgentSite, AgentSnapshot, AgentSnapshotDiffResponse, AgentSourcePosition, AgentSourceSpan,
    AgentUnresolved, CommonRequest, ContractBuildError, Cursor, DurableSubmitResult, ErrorEnvelope,
    LogicalRepositoryId, MAX_AGENT_CHANGED_FIELDS, MAX_AGENT_CONDITION_BYTES,
    MAX_AGENT_CORRELATION_REASONS, MAX_AGENT_CYCLE_NODES, MAX_AGENT_EVIDENCE_ITEMS,
    MAX_AGENT_IMPORT_SPECIFIER_BYTES, MAX_AGENT_PHASES, MAX_AGENT_QUERY_VALUES,
    MAX_AGENT_REPOSITORY_ITEMS, MAX_PAGE_BYTES, MAX_PAGE_ITEMS, MAX_TASK_TTL_MS, MIN_TASK_TTL_MS,
    OperationAccepted, OperationRecoveryTools, Page, PageByteLimit, PageRequest, PageSize,
    PortableTerminalOutputContract, RepositoryRelativePath, SnapshotId, SnapshotSelector,
    SuccessEnvelope, TASK_POLL_INTERVAL_MS, TaskAccepted, TasksNegotiation, canonical_json_bytes,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::Digest as _;

const OPERATION_ID: &str = "op_0123456789abcdef0123456789abcdef";
const SNAPSHOT_ID: &str =
    "snapshot:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn parse<T>(value: &str) -> T
where
    T: std::str::FromStr,
    T::Err: std::fmt::Debug,
{
    value.parse().expect("sample scalar must be valid")
}

fn source_span() -> AgentSourceSpan {
    AgentSourceSpan::new(
        parse("src/lib.rs"),
        AgentSourcePosition::new(
            NonZeroU32::new(1).expect("non-zero"),
            NonZeroU32::new(2).expect("non-zero"),
        ),
        AgentSourcePosition::new(
            NonZeroU32::new(3).expect("non-zero"),
            NonZeroU32::new(4).expect("non-zero"),
        ),
    )
    .expect("ordered source span")
}

fn evidence() -> AgentEvidence {
    AgentEvidence::new(
        AgentEvidenceKind::Semantic,
        parse("rust-analyzer"),
        parse("0.0.330"),
        Some(source_span()),
    )
}

fn import_evidence() -> AgentImportEvidence {
    AgentImportEvidence::new(
        parse("@/lib/foo"),
        Some(AgentImportBindingKind::Named),
        Some(parse("fooHelper")),
        None,
        false,
    )
    .expect("bounded import evidence")
}

fn evidence_with_import() -> AgentEvidence {
    AgentEvidence::new(
        AgentEvidenceKind::Semantic,
        parse("typescript-native-typechecker"),
        parse("7.0.2"),
        Some(source_span()),
    )
    .with_import(import_evidence())
}

fn node() -> AgentNode {
    AgentNode::new(
        parse("node:src"),
        parse("module"),
        parse("repo://src/lib.rs"),
        Some(parse("crate::lib")),
        Some(parse("src/lib.rs")),
    )
}

fn node_summary() -> AgentNodeSummary {
    AgentNodeSummary::new(
        parse("node:src"),
        parse("module"),
        parse("repo://src/lib.rs"),
        parse("crate::lib"),
    )
}

fn query_row() -> AgentQueryRow {
    serde_json::from_value(json!({
        "values":[
            {"kind":"text","value":"node:src"},
            {"kind":"node","node_id":"node:dependency"}
        ]
    }))
    .expect("representative bounded query row")
}

fn runtime_validation() -> AgentRuntimeValidationResponse {
    serde_json::from_value(json!({
        "schema_version":"1.0",
        "profile_match":{"status":"resolved","parent_profile_id":"profile:fixture"},
        "summary":{
            "events":1,
            "resolved_targets":1,
            "external_targets":0,
            "unresolved_targets":0,
            "redacted_values":1
        },
        "events":{
            "items":[{
                "id":"runtime-event:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "sequence":1,
                "dependency_kind":"imports",
                "source":{"status":"resolved","node_id":"node:src"},
                "target":{"status":"resolved","node_id":"node:dependency"},
                "count":1
            }],
            "returned_items":1,
            "total_items":1,
            "complete":true
        }
    }))
    .expect("representative runtime validation")
}

fn completed_snapshot() -> AgentCompletedSnapshot {
    serde_json::from_value(json!({
        "snapshot_id": SNAPSHOT_ID,
        "names": ["baseline"],
        "status": "completed",
        "source_kind": "scan",
        "source_attempt_id": "scan:fixture",
        "scan_id": "scan:fixture",
        "runtime_session_ids": [],
        "profile_ids": ["profile:default"],
        "source_revision": "revision-1",
        "created_at": "2026-08-06T00:00:00.000Z",
        "coverage": {
            "profiles": 1,
            "files_discovered": 1,
            "files_analyzed": 1,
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
        }
    }))
    .expect("representative completed snapshot")
}

fn build_outcome() -> AgentBuildOutcome {
    serde_json::from_value(json!({
        "build_id": "build:fixture",
        "status": "completed",
        "project_execution": "executed",
        "project_code_executed": true,
        "isolation_strength": "best_effort",
        "network_isolation": "best_effort",
        "source_non_mutation_guaranteed": false,
        "mutation_diagnostics": ["best_effort_isolation_does_not_prevent_source_mutation"],
        "snapshot_id": SNAPSHOT_ID,
        "host_risk": {
            "human_confirmation_required": true,
            "acknowledgement_is_not_authorization": true,
            "source_mutation_possible": true,
            "network_access_possible": true
        }
    }))
    .expect("representative build outcome")
}

#[test]
fn portable_terminal_output_is_deserialized_only_by_its_originating_tool_contract() {
    let repository_id: LogicalRepositoryId = parse("repo-1");
    let daemon_status: AgentDaemonStatus = serde_json::from_value(json!({
        "schema_version": "depgraph-daemon-v1",
        "phase": "stopped",
        "started_at": "2026-08-08T00:00:00.000Z",
        "stopped_at": "2026-08-08T00:00:01.000Z",
        "debounce_milliseconds": 0,
        "pending_change_count": 0,
        "recovered_attempts": {"scan_attempt_ids": [], "build_attempt_ids": []}
    }))
    .unwrap();
    let envelope = SuccessEnvelope::new(repository_id, None, daemon_status);
    let value = serde_json::to_value(&envelope).unwrap();

    let daemon =
        PortableTerminalOutputContract::for_originating_tool("daemon_start_submit").unwrap();
    let daemon_start = json!({
        "contract_version": "depgraph-mcp-tools-v1",
        "repository_id": "repo-1",
        "result": {"action": "start", "phase": "running"}
    });
    assert!(daemon.deserialize(daemon_start).is_ok());
    assert!(daemon.deserialize(value.clone()).is_err());
    let daemon_stop = PortableTerminalOutputContract::for_originating_tool("daemon_stop").unwrap();
    assert!(
        daemon_stop
            .deserialize(json!({
                "contract_version": "depgraph-mcp-tools-v1",
                "repository_id": "repo-1",
                "result": {"action": "stop", "phase": "stopped"}
            }))
            .is_ok()
    );
    assert!(
        daemon_stop
            .deserialize(json!({
                "contract_version": "depgraph-mcp-tools-v1",
                "repository_id": "repo-1",
                "result": {"action": "start", "phase": "running"}
            }))
            .is_err()
    );
    let scan = PortableTerminalOutputContract::for_originating_tool("scan_submit").unwrap();
    let scan_outcome: AgentScanOutcome = serde_json::from_value(json!({
        "scan_id": "scan:fixture",
        "status": "completed",
        "project_code_executed": false,
        "cache": {"hits": 1, "misses": 2},
        "coverage": {
            "profiles": 1,
            "files_discovered": 1,
            "files_analyzed": 1,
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
        }
    }))
    .unwrap();
    assert_eq!(scan_outcome.cache().hits(), 1);
    assert_eq!(scan_outcome.cache().misses(), 2);
    let scan_envelope =
        SuccessEnvelope::new(parse("repo-1"), Some(parse(SNAPSHOT_ID)), scan_outcome);
    assert!(
        scan.deserialize(serde_json::to_value(&scan_envelope).unwrap())
            .is_ok()
    );
    let mut unsafe_scan = serde_json::to_value(&scan_envelope).unwrap();
    unsafe_scan["result"]["project_code_executed"] = json!(true);
    assert!(scan.deserialize(unsafe_scan).is_err());
    let mut snapshotless_scan = serde_json::to_value(&scan_envelope).unwrap();
    snapshotless_scan
        .as_object_mut()
        .unwrap()
        .remove("snapshot_id");
    assert!(scan.deserialize(snapshotless_scan).is_err());

    let v2_completed = json!({
        "contract_version": "depgraph-mcp-tools-v1",
        "repository_id": "repo-1",
        "snapshot_id": SNAPSHOT_ID,
        "result": {
            "contract_version": "depgraph-agent-scan-outcome-v2",
            "scan_id": "scan:v2-completed",
            "status": "completed",
            "project_code_executed": false,
            "cache": {"hits": 1, "misses": 0},
            "coverage": {
                "profiles": 1,
                "files_discovered": 1,
                "files_analyzed": 1,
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
            },
            "completed_snapshot_id": SNAPSHOT_ID,
            "analysis_coverage": {
                "contract_version": "depgraph-analysis-unit-v2",
                "expected_units": 1,
                "completed_units": 1,
                "failed_units": 0,
                "unanalysed_units": 0,
                "cancelled_units": 0,
                "semantic_complete_units": 0,
                "complete": true,
                "reasons": []
            }
        }
    });
    assert!(scan.deserialize(v2_completed.clone()).is_ok());

    let v2_partial = json!({
        "contract_version": "depgraph-mcp-tools-v1",
        "repository_id": "repo-1",
        "snapshot_id": null,
        "result": {
            "contract_version": "depgraph-agent-scan-outcome-v2",
            "scan_id": "scan:v2-partial",
            "status": "partial",
            "project_code_executed": false,
            "cache": {"hits": 0, "misses": 1},
            "coverage": {
                "profiles": 1,
                "files_discovered": 1,
                "files_analyzed": 0,
                "files_skipped": 1,
                "dependency_sites": 0,
                "resolved": 0,
                "candidates": 0,
                "external": 0,
                "unresolved": 0,
                "unsupported_syntax": 0,
                "project_code_executed": false,
                "completeness": [],
                "reasons": ["analysis-unit-incomplete"]
            },
            "analysis_coverage": {
                "contract_version": "depgraph-analysis-unit-v2",
                "expected_units": 1,
                "completed_units": 0,
                "failed_units": 0,
                "unanalysed_units": 1,
                "cancelled_units": 0,
                "semantic_complete_units": 0,
                "complete": false,
                "reasons": ["analysis-unit-incomplete"]
            }
        }
    });
    assert!(scan.deserialize(v2_partial.clone()).is_ok());

    let mut completed_snapshot_mismatch = v2_completed;
    completed_snapshot_mismatch["snapshot_id"] = serde_json::Value::Null;
    assert!(scan.deserialize(completed_snapshot_mismatch).is_err());
    let mut partial_snapshot_mismatch = v2_partial;
    partial_snapshot_mismatch["snapshot_id"] = json!(SNAPSHOT_ID);
    assert!(scan.deserialize(partial_snapshot_mismatch).is_err());

    let runtime_outcome: AgentRuntimeOutcome = serde_json::from_value(json!({
        "import_id":"runtime-import:fixture",
        "session_id":"runtime-session:fixture",
        "snapshot_id":SNAPSHOT_ID,
        "status":"completed",
        "deduplicated":false
    }))
    .unwrap();
    let runtime_envelope =
        SuccessEnvelope::new(parse("repo-1"), Some(parse(SNAPSHOT_ID)), runtime_outcome);
    let runtime =
        PortableTerminalOutputContract::for_originating_tool("runtime_trace_import_submit")
            .unwrap();
    assert!(
        runtime
            .deserialize(serde_json::to_value(&runtime_envelope).unwrap())
            .is_ok()
    );
    let mut mismatched_runtime = serde_json::to_value(&runtime_envelope).unwrap();
    mismatched_runtime["snapshot_id"] = json!(format!("snapshot:sha256:{}", "b".repeat(64)));
    assert!(runtime.deserialize(mismatched_runtime).is_err());
    assert!(
        scan.deserialize(serde_json::to_value(runtime_envelope).unwrap())
            .is_err()
    );

    let mut mismatched_envelope = value;
    mismatched_envelope["snapshot_id"] = json!(SNAPSHOT_ID);
    assert!(daemon.deserialize(mismatched_envelope).is_err());
    let mut unknown_field = serde_json::to_value(&envelope).unwrap();
    unknown_field["result"]["raw_journal_payload"] = json!(true);
    assert!(daemon.deserialize(unknown_field).is_err());
    assert!(daemon.deserialize(json!({"arbitrary": true})).is_err());
}

#[test]
fn resolve_build_outcome_requires_explicit_host_risk_and_enforced_guarantees() {
    let valid = serde_json::to_value(build_outcome()).unwrap();
    let outcome: AgentBuildOutcome = serde_json::from_value(valid.clone()).unwrap();
    assert!(outcome.project_code_executed());
    assert!(!outcome.source_non_mutation_guaranteed());
    assert_eq!(
        outcome.snapshot_id().map(SnapshotId::as_str),
        Some(SNAPSHOT_ID)
    );
    assert!(outcome.host_risk().human_confirmation_required());
    assert!(outcome.host_risk().acknowledgement_is_not_authorization());

    let contract = PortableTerminalOutputContract::for_originating_tool("resolve_build_submit")
        .expect("resolve_build_submit has a closed terminal contract");
    let envelope = SuccessEnvelope::new(parse("repo-1"), Some(parse(SNAPSHOT_ID)), outcome);
    assert!(
        contract
            .deserialize(serde_json::to_value(&envelope).unwrap())
            .is_ok()
    );

    let mut audit_only_value = valid.clone();
    audit_only_value["snapshot_id"] = serde_json::Value::Null;
    let audit_only: AgentBuildOutcome = serde_json::from_value(audit_only_value).unwrap();
    assert!(audit_only.snapshot_id().is_none());
    let audit_only_envelope = SuccessEnvelope::new(parse("repo-1"), None, audit_only);
    assert!(
        contract
            .deserialize(serde_json::to_value(&audit_only_envelope).unwrap())
            .is_ok()
    );

    let mut mismatched_snapshot = serde_json::to_value(&envelope).unwrap();
    mismatched_snapshot["snapshot_id"] = json!(format!("snapshot:sha256:{}", "b".repeat(64)));
    assert!(contract.deserialize(mismatched_snapshot).is_err());

    let mut false_confirmation = valid.clone();
    false_confirmation["host_risk"]["human_confirmation_required"] = json!(false);
    assert!(serde_json::from_value::<AgentBuildOutcome>(false_confirmation).is_err());

    let mut acknowledgement_as_authority = valid.clone();
    acknowledgement_as_authority["host_risk"]["acknowledgement_is_not_authorization"] =
        json!(false);
    assert!(serde_json::from_value::<AgentBuildOutcome>(acknowledgement_as_authority).is_err());

    let mut false_guarantee = valid.clone();
    false_guarantee["source_non_mutation_guaranteed"] = json!(true);
    assert!(serde_json::from_value::<AgentBuildOutcome>(false_guarantee).is_err());

    let mut missing_best_effort_diagnostic = valid;
    missing_best_effort_diagnostic["mutation_diagnostics"] = json!([]);
    assert!(serde_json::from_value::<AgentBuildOutcome>(missing_best_effort_diagnostic).is_err());

    let mut snapshotless_cache_reuse = serde_json::to_value(build_outcome()).unwrap();
    snapshotless_cache_reuse["project_execution"] = json!("cache_reused");
    snapshotless_cache_reuse["project_code_executed"] = json!(false);
    snapshotless_cache_reuse["snapshot_id"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<AgentBuildOutcome>(snapshotless_cache_reuse).is_err());
}

#[test]
fn agent_export_outcome_revalidates_its_closed_public_shape() {
    let digest = "a".repeat(64);
    let outcome = AgentExportOutcome::new(
        "artifacts/graph.json",
        AgentGraphExportFormat::Json,
        42,
        &digest,
    )
    .expect("representative file export outcome is valid");
    assert_eq!(
        serde_json::to_value(&outcome).unwrap(),
        json!({
            "output_path": "artifacts/graph.json",
            "format": "json",
            "output_bytes": 42,
            "content_sha256": digest,
        })
    );

    assert!(
        AgentExportOutcome::new(
            "/private/graph.json",
            AgentGraphExportFormat::Json,
            42,
            "a".repeat(64),
        )
        .is_err()
    );
    assert!(
        AgentExportOutcome::new(
            "graph.json",
            AgentGraphExportFormat::Json,
            0,
            "a".repeat(64),
        )
        .is_err()
    );
    assert!(
        AgentExportOutcome::new(
            "graph.json",
            AgentGraphExportFormat::Json,
            42,
            "A".repeat(64),
        )
        .is_err()
    );
    for invalid in [
        json!({"output_path":"../graph.json","format":"json","output_bytes":42,"content_sha256":"a".repeat(64)}),
        json!({"output_path":"graph.json","format":"yaml","output_bytes":42,"content_sha256":"a".repeat(64)}),
        json!({"output_path":"graph.json","format":"json","output_bytes":42,"content_sha256":"a".repeat(64),"temporary_path":"/private/stage"}),
    ] {
        assert!(serde_json::from_value::<AgentExportOutcome>(invalid).is_err());
    }
}

#[test]
fn repository_write_outcome_schemas_match_runtime_invariants() {
    let init = serde_json::to_value(schemars::schema_for!(AgentRepositoryInitOutcome)).unwrap();
    assert_eq!(
        init["properties"]["output_path"]["const"],
        json!(".depgraph.toml")
    );

    let export = serde_json::to_value(schemars::schema_for!(AgentExportOutcome)).unwrap();
    assert_eq!(export["properties"]["output_bytes"]["minimum"], json!(1));
}

#[test]
fn export_file_terminal_output_is_bound_to_its_closed_originating_contract() {
    let outcome = AgentExportOutcome::new(
        "artifacts/graph.json",
        AgentGraphExportFormat::Json,
        42,
        "a".repeat(64),
    )
    .unwrap();
    let envelope = SuccessEnvelope::new(parse("repo-1"), Some(parse(SNAPSHOT_ID)), outcome);
    let contract = PortableTerminalOutputContract::for_originating_tool("export_file")
        .expect("export_file has a closed terminal contract");

    assert!(
        contract
            .deserialize(serde_json::to_value(&envelope).unwrap())
            .is_ok()
    );
    let mut snapshotless = serde_json::to_value(&envelope).unwrap();
    snapshotless.as_object_mut().unwrap().remove("snapshot_id");
    assert!(contract.deserialize(snapshotless).is_err());
    let mut extra = serde_json::to_value(envelope).unwrap();
    extra["result"]["content"] = json!("raw graph must stay private");
    assert!(contract.deserialize(extra).is_err());
}

#[test]
fn repository_init_outcome_contains_only_the_fixed_relative_config_path() {
    let outcome = AgentRepositoryInitOutcome::new(".depgraph.toml").unwrap();
    assert_eq!(
        serde_json::to_value(&outcome).unwrap(),
        json!({"output_path": ".depgraph.toml"})
    );
    assert!(AgentRepositoryInitOutcome::new("nested/.depgraph.toml").is_err());
    assert!(AgentRepositoryInitOutcome::new("/private/.depgraph.toml").is_err());
    assert!(
        serde_json::from_value::<AgentRepositoryInitOutcome>(json!({
            "output_path": ".depgraph.toml",
            "root": "/private/repository"
        }))
        .is_err()
    );
}

fn context() -> AgentContext {
    AgentContext::new(
        parse("repo-1"),
        vec![AgentCapability::Read],
        AgentCurrentSnapshot::available(completed_snapshot()),
    )
    .expect("representative context")
}

fn repository_summary(repository_id: &str) -> AgentRepositorySummary {
    AgentRepositorySummary::new(
        parse(repository_id),
        AgentCurrentSnapshot::available(completed_snapshot()),
    )
}

fn repository_list() -> AgentRepositoryList {
    AgentRepositoryList::new(vec![repository_summary("repo-1")]).expect("representative list")
}

fn repository_error() -> AgentError {
    AgentError::new(
        AgentErrorCode::InvalidArgument,
        false,
        AgentRemediation::CorrectInput,
        Some(AgentErrorDetails::Repository {
            available_repository_ids: AgentRepositoryIds::single(parse("repo-1")),
        }),
    )
}

fn named_snapshot() -> AgentNamedSnapshot {
    AgentNamedSnapshot::new(
        parse("baseline"),
        parse("2026-08-06T00:00:01.000Z"),
        completed_snapshot(),
    )
}

fn site() -> AgentSite {
    AgentSite::new(
        parse("site:import-1"),
        parse("node:src"),
        parse("import"),
        parse("crate::dependency"),
        AgentResolutionStatus::Resolved,
        parse("profile:default"),
        vec![parse("node:dependency")],
        Some(source_span()),
        vec![evidence()],
    )
    .expect("bounded site")
}

fn edge() -> AgentEdge {
    AgentEdge::new(
        parse("edge:import-1"),
        parse("node:src"),
        parse("node:dependency"),
        parse("imports"),
        AgentPhase::Semantic,
        AgentResolutionStatus::Resolved,
        AgentPrecision::Exact,
        parse("profile:default"),
        Some(parse("site:import-1")),
        Some(parse("cfg(test)")),
        vec![evidence()],
    )
    .expect("bounded edge")
}

#[test]
fn agent_edge_accepts_a_rendered_condition_larger_than_an_agent_label() {
    let values: Vec<Value> = (0..40)
        .map(|index| Value::String(format!("enabled-{index:02}")))
        .collect();
    let condition = depgraph_core::query::render_condition(&json!({
        "op": "in",
        "key": "feature",
        "values": values,
    }));
    assert!(condition.len() > depgraph_agent_contract::MAX_AGENT_LABEL_BYTES);

    AgentEdge::new_with_condition(
        parse("edge:long-condition"),
        parse("node:src"),
        parse("node:dependency"),
        parse("imports"),
        AgentPhase::Semantic,
        AgentResolutionStatus::Resolved,
        AgentPrecision::Exact,
        parse("profile:default"),
        None,
        Some(parse(&condition)),
        vec![],
    )
    .expect("valid persisted conditions must not be constrained by label length");
}

#[test]
fn agent_condition_enforces_the_routable_utf8_byte_boundary() {
    assert!(AgentCondition::parse("x".repeat(MAX_AGENT_CONDITION_BYTES)).is_ok());
    assert!(AgentCondition::parse("é".repeat(MAX_AGENT_CONDITION_BYTES / 2)).is_ok());
    assert!(AgentCondition::parse("x".repeat(MAX_AGENT_CONDITION_BYTES + 1)).is_err());
    assert!(AgentCondition::parse("feature\u{0085}enabled").is_err());
}

#[test]
fn agent_edge_legacy_constructor_accepts_agent_labels() {
    AgentEdge::new(
        parse("edge:legacy-condition"),
        parse("node:src"),
        parse("node:dependency"),
        parse("imports"),
        AgentPhase::Semantic,
        AgentResolutionStatus::Resolved,
        AgentPrecision::Exact,
        parse("profile:default"),
        None,
        Some(parse("true")),
        vec![],
    )
    .expect("the original AgentLabel constructor remains source-compatible");
}

fn unresolved_site() -> AgentSite {
    AgentSite::new(
        parse("site:unresolved-1"),
        parse("node:src"),
        parse("import"),
        parse("crate::missing"),
        AgentResolutionStatus::Unresolved,
        parse("profile:default"),
        vec![parse("node:dependency")],
        Some(source_span()),
        vec![evidence()],
    )
    .expect("bounded unresolved site")
}

fn dependency_node() -> AgentNode {
    AgentNode::new(
        parse("node:dependency"),
        parse("module"),
        parse("repo://src/dependency.rs"),
        Some(parse("crate::dependency")),
        Some(parse("src/dependency.rs")),
    )
}

fn path_step() -> AgentPathStep {
    AgentPathStep::new(node(), edge(), dependency_node()).expect("connected path step")
}

fn impact() -> AgentImpact {
    AgentImpact::new(node(), 0, parse("node:src"), Vec::new()).expect("sample impact")
}

fn impact_response() -> AgentImpactResponse {
    AgentImpactResponse::new(
        node(),
        true,
        None,
        Page::new(vec![impact()], 1, true, None).expect("sample impact page"),
    )
    .expect("consistent impact response")
}

fn cycle() -> AgentCycle {
    AgentCycle::new(
        AgentCycleLevel::File,
        vec![
            parse("node:src"),
            parse("node:dependency"),
            parse("node:src"),
        ],
    )
    .expect("sample cycle")
}

fn unresolved() -> AgentUnresolved {
    AgentUnresolved::new(
        unresolved_site(),
        vec![AgentPhase::Source, AgentPhase::Semantic],
        Some(parse("profile:default")),
        Some(AgentCorrelationStatus::Unobserved),
        vec![AgentCorrelationDifference::NotObserved],
    )
    .expect("sample unresolved site")
}

fn operation() -> OperationAccepted {
    OperationAccepted::new(parse(OPERATION_ID))
}

fn error() -> AgentError {
    AgentError::new(
        AgentErrorCode::OperationNotReady,
        true,
        AgentRemediation::PollOperation,
        Some(AgentErrorDetails::Operation {
            operation_id: parse(OPERATION_ID),
        }),
    )
}

fn assert_unknown_field_rejected<T>(case: &str, mut value: Value)
where
    T: DeserializeOwned,
{
    value
        .as_object_mut()
        .expect("representative value must be an object")
        .insert("unexpected".to_owned(), Value::Bool(true));
    let error = serde_json::from_value::<T>(value)
        .err()
        .unwrap_or_else(|| panic!("{case} accepted an unknown field"));
    let message = error.to_string();
    assert!(
        message.contains("unknown field") || message.contains("did not match any variant"),
        "{case} failed for the wrong reason: {error}"
    );
}

#[test]
fn serde_rejects_unknown_fields_for_every_object_and_tagged_enum_branch() {
    assert_unknown_field_rejected::<CommonRequest>(
        "CommonRequest",
        json!({"contract_version":"depgraph-mcp-tools-v1","repository_id":"repo-1"}),
    );
    assert_unknown_field_rejected::<SnapshotSelector>(
        "SnapshotSelector::Current",
        json!({"kind":"current"}),
    );
    assert_unknown_field_rejected::<SnapshotSelector>(
        "SnapshotSelector::Name",
        json!({"kind":"name","name":"baseline"}),
    );
    assert_unknown_field_rejected::<SnapshotSelector>(
        "SnapshotSelector::Id",
        json!({"kind":"id","snapshot_id":SNAPSHOT_ID}),
    );
    assert_unknown_field_rejected::<PageRequest>(
        "PageRequest",
        json!({"max_items":100,"max_bytes":1048576}),
    );
    assert_unknown_field_rejected::<AgentSourcePosition>(
        "AgentSourcePosition",
        json!({"line":1,"column":2}),
    );
    assert_unknown_field_rejected::<AgentSourceSpan>(
        "AgentSourceSpan",
        json!({"path":"src/lib.rs","start":{"line":1,"column":2},"end":{"line":3,"column":4}}),
    );
    assert_unknown_field_rejected::<AgentEvidence>(
        "AgentEvidence",
        serde_json::to_value(evidence()).expect("serialize evidence"),
    );
    assert_unknown_field_rejected::<AgentEvidence>(
        "AgentEvidence with import",
        serde_json::to_value(evidence_with_import()).expect("serialize evidence"),
    );
    assert_unknown_field_rejected::<AgentImportEvidence>(
        "AgentImportEvidence",
        serde_json::to_value(import_evidence()).expect("serialize import"),
    );
    assert_unknown_field_rejected::<AgentNode>(
        "AgentNode",
        serde_json::to_value(node()).expect("serialize node"),
    );
    assert_unknown_field_rejected::<AgentNodeSummary>(
        "AgentNodeSummary",
        serde_json::to_value(node_summary()).expect("serialize node summary"),
    );
    assert_unknown_field_rejected::<AgentCoverage>(
        "AgentCoverage",
        serde_json::to_value(completed_snapshot()).expect("serialize snapshot")["coverage"].clone(),
    );
    assert_unknown_field_rejected::<AgentCompletedSnapshot>(
        "AgentCompletedSnapshot",
        serde_json::to_value(completed_snapshot()).expect("serialize completed snapshot"),
    );
    assert_unknown_field_rejected::<AgentNamedSnapshot>(
        "AgentNamedSnapshot",
        serde_json::to_value(named_snapshot()).expect("serialize named snapshot"),
    );
    assert_unknown_field_rejected::<AgentContext>(
        "AgentContext",
        serde_json::to_value(context()).expect("serialize context"),
    );
    assert_unknown_field_rejected::<AgentSite>(
        "AgentSite",
        serde_json::to_value(site()).expect("serialize site"),
    );
    assert_unknown_field_rejected::<AgentEdge>(
        "AgentEdge",
        serde_json::to_value(edge()).expect("serialize edge"),
    );
    assert_unknown_field_rejected::<AgentPathStep>(
        "AgentPathStep",
        serde_json::to_value(path_step()).expect("serialize path step"),
    );
    assert_unknown_field_rejected::<AgentDependenciesResponse>(
        "AgentDependenciesResponse",
        serde_json::to_value(
            AgentDependenciesResponse::new(
                node(),
                AgentDependencyDirection::Outgoing,
                false,
                true,
                1,
                Page::new(vec![edge()], 1, true, None).expect("complete dependency page"),
            )
            .expect("dependency response"),
        )
        .expect("serialize dependency response"),
    );
    assert_unknown_field_rejected::<AgentPathResponse>(
        "AgentPathResponse",
        serde_json::to_value(
            AgentPathResponse::new(node(), dependency_node(), true, 1, vec![path_step()])
                .expect("path response"),
        )
        .expect("serialize path response"),
    );
    assert_unknown_field_rejected::<AgentImpact>(
        "AgentImpact",
        serde_json::to_value(impact()).expect("serialize impact"),
    );
    assert_unknown_field_rejected::<AgentImpactResponse>(
        "AgentImpactResponse",
        serde_json::to_value(impact_response()).expect("serialize impact response"),
    );
    assert_unknown_field_rejected::<AgentCycle>(
        "AgentCycle",
        serde_json::to_value(cycle()).expect("serialize cycle"),
    );
    assert_unknown_field_rejected::<AgentUnresolved>(
        "AgentUnresolved",
        serde_json::to_value(unresolved()).expect("serialize unresolved"),
    );
    assert_unknown_field_rejected::<AgentChangedSince>(
        "AgentChangedSince",
        json!({
            "requested_ref":"HEAD",
            "resolved_ref":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "merge_base":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "changed_paths":1,
            "mapped_nodes":1
        }),
    );
    assert_unknown_field_rejected::<AgentSnapshot>(
        "AgentSnapshot::Available",
        json!({"availability":"available","snapshot_id":SNAPSHOT_ID,"name":"baseline"}),
    );
    assert_unknown_field_rejected::<AgentSnapshot>(
        "AgentSnapshot::Unavailable",
        json!({"availability":"unavailable"}),
    );
    assert_unknown_field_rejected::<Page<AgentNode>>(
        "Page<AgentNode>",
        json!({"items":[],"returned_items":0,"total_items":0,"complete":true}),
    );
    assert_unknown_field_rejected::<SuccessEnvelope<AgentNode>>(
        "SuccessEnvelope<AgentNode>",
        json!({"contract_version":"depgraph-mcp-tools-v1","repository_id":"repo-1","snapshot_id":SNAPSHOT_ID,"result":serde_json::to_value(node()).expect("serialize node")}),
    );
    assert_unknown_field_rejected::<AgentErrorDetails>(
        "AgentErrorDetails::RequiredCapability",
        json!({"kind":"required_capability","capability":"read"}),
    );
    assert_unknown_field_rejected::<AgentErrorDetails>(
        "AgentErrorDetails::ResourceLimit",
        json!({"kind":"resource_limit","limit":"page_items","maximum":1000}),
    );
    assert_unknown_field_rejected::<AgentErrorDetails>(
        "AgentErrorDetails::Operation",
        json!({"kind":"operation","operation_id":OPERATION_ID}),
    );
    assert_unknown_field_rejected::<AgentErrorDetails>(
        "AgentErrorDetails::Repository",
        json!({"kind":"repository","available_repository_ids":["repo-1"]}),
    );
    assert_unknown_field_rejected::<AgentRepositorySummary>(
        "AgentRepositorySummary",
        serde_json::to_value(repository_summary("repo-1")).expect("serialize summary"),
    );
    assert_unknown_field_rejected::<AgentRepositoryList>(
        "AgentRepositoryList",
        serde_json::to_value(repository_list()).expect("serialize repository list"),
    );
    assert_unknown_field_rejected::<AgentError>(
        "AgentError",
        serde_json::to_value(error()).expect("serialize error"),
    );
    assert_unknown_field_rejected::<ErrorEnvelope>(
        "ErrorEnvelope",
        serde_json::to_value(ErrorEnvelope::new(parse("repo-1"), error()))
            .expect("serialize error envelope"),
    );
    assert_unknown_field_rejected::<OperationRecoveryTools>(
        "OperationRecoveryTools",
        json!({"status":"operation_get","result":"operation_result","cancel":"operation_cancel"}),
    );
    assert_unknown_field_rejected::<OperationAccepted>(
        "OperationAccepted",
        serde_json::to_value(operation()).expect("serialize operation"),
    );
    assert_unknown_field_rejected::<TaskAccepted>(
        "TaskAccepted",
        json!({"resultType":"task","taskId":OPERATION_ID,"status":"working","createdAtMs":1700000000000_u64,"updatedAtMs":1700000000100_u64,"pollIntervalMs":TASK_POLL_INTERVAL_MS,"ttlMs":MIN_TASK_TTL_MS}),
    );
    assert_unknown_field_rejected::<DurableSubmitResult>(
        "DurableSubmitResult::Baseline",
        serde_json::to_value(operation()).expect("serialize operation"),
    );
    assert_unknown_field_rejected::<DurableSubmitResult>(
        "DurableSubmitResult::Task",
        json!({"resultType":"task","taskId":OPERATION_ID,"status":"working","createdAtMs":1700000000000_u64,"updatedAtMs":1700000000100_u64,"pollIntervalMs":TASK_POLL_INTERVAL_MS,"ttlMs":MIN_TASK_TTL_MS}),
    );
}

#[test]
fn dependency_and_path_contracts_validate_topology_and_completion_state() {
    let dependency_page = Page::new(vec![edge()], 1, true, None).expect("complete edge page");
    let response = AgentDependenciesResponse::new(
        node(),
        AgentDependencyDirection::Outgoing,
        false,
        true,
        1,
        dependency_page,
    )
    .expect("consistent dependencies response");
    let value = serde_json::to_value(response).expect("serialize response");
    assert_eq!(
        value,
        json!({
            "root": serde_json::to_value(node()).expect("root"),
            "direction": "outgoing",
            "transitive": false,
            "traversal_complete": true,
            "traversed_edges": 1,
            "edges": {
                "items": [serde_json::to_value(edge()).expect("edge")],
                "returned_items": 1,
                "total_items": 1,
                "complete": true
            }
        })
    );

    let found = AgentPathResponse::new(node(), dependency_node(), true, 1, vec![path_step()])
        .expect("connected found path");
    assert_eq!(
        serde_json::to_value(found).expect("serialize path")["path_found"],
        true
    );
    assert!(
        AgentPathResponse::new(node(), dependency_node(), false, 1, vec![path_step()]).is_err(),
        "an unreachable response must never contain partial path steps"
    );
    assert!(
        AgentPathResponse::new(node(), dependency_node(), true, 1, Vec::new()).is_err(),
        "different endpoints require a non-empty found path"
    );

    let wrong_target = AgentNode::new(
        parse("node:wrong"),
        parse("module"),
        parse("repo://src/wrong.rs"),
        None,
        None,
    );
    assert!(AgentPathStep::new(node(), edge(), wrong_target).is_err());
}

#[test]
fn issue_303_closed_results_reject_unknown_enums_and_unbounded_shapes() {
    assert_eq!(
        AgentImpact::new(node(), 0, parse("node:dependency"), Vec::new()),
        Err(ContractBuildError::PathTopology)
    );
    assert_eq!(
        AgentImpactResponse::new(
            node(),
            true,
            None,
            Page::new(Vec::new(), 0, true, None).expect("empty page"),
        ),
        Err(ContractBuildError::ImpactState)
    );
    assert_eq!(
        AgentUnresolved::new(
            unresolved_site(),
            Vec::new(),
            None,
            Some(AgentCorrelationStatus::Unobserved),
            Vec::new(),
        ),
        Err(ContractBuildError::UnresolvedState)
    );
    assert!(
        serde_json::from_value::<AgentCycle>(json!({
            "level":"directory",
            "node_ids":["node:src","node:src"]
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<AgentCycle>(json!({
            "level":"file",
            "node_ids":["node:src","node:dependency"]
        }))
        .is_err(),
        "a cycle must close at its starting node"
    );
    assert_eq!(
        AgentCycle::new(
            AgentCycleLevel::File,
            vec![parse("node:src"), parse("node:dependency")]
        ),
        Err(ContractBuildError::CycleTopology)
    );
    assert_eq!(
        AgentCycle::new(
            AgentCycleLevel::File,
            vec![parse("node:src"); MAX_AGENT_CYCLE_NODES + 1]
        ),
        Err(ContractBuildError::TooManyCycleNodes)
    );

    let unresolved_value = serde_json::to_value(unresolved()).expect("serialize unresolved");
    let mut invalid_status = unresolved_value.clone();
    invalid_status["correlation_status"] = json!("maybe");
    assert!(serde_json::from_value::<AgentUnresolved>(invalid_status).is_err());
    let mut invalid_reason = unresolved_value;
    invalid_reason["observed_difference_reasons"] = json!(["private_reason"]);
    assert!(serde_json::from_value::<AgentUnresolved>(invalid_reason).is_err());
    assert_eq!(
        AgentUnresolved::new(
            site(),
            Vec::new(),
            None,
            None,
            vec![AgentCorrelationDifference::NotObserved; MAX_AGENT_CORRELATION_REASONS + 1],
        ),
        Err(ContractBuildError::TooManyCorrelationReasons)
    );
    assert!(
        AgentUnresolved::new(
            unresolved_site(),
            vec![AgentPhase::Source; MAX_AGENT_PHASES],
            None,
            None,
            Vec::new(),
        )
        .is_ok()
    );
    assert_eq!(
        AgentUnresolved::new(
            unresolved_site(),
            vec![AgentPhase::Source; MAX_AGENT_PHASES + 1],
            None,
            None,
            Vec::new(),
        ),
        Err(ContractBuildError::TooManyPhases)
    );
}

#[test]
fn issue_304_query_and_runtime_dtos_reject_forged_shapes_and_counts() {
    assert!(serde_json::from_value::<AgentQueryRow>(json!({"values":[]})).is_err());
    let too_wide = json!({
        "values": (0..=MAX_AGENT_QUERY_VALUES)
            .map(|_| json!({"kind":"null"}))
            .collect::<Vec<_>>()
    });
    assert!(serde_json::from_value::<AgentQueryRow>(too_wide).is_err());
    assert!(
        serde_json::from_value::<AgentQueryRow>(json!({
            "values":[{
                "kind":"path",
                "path_id":"query-path:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "depth":2,
                "direction":"forward",
                "node_ids":["node:a","node:b"],
                "edge_ids":["edge:a"]
            }]
        }))
        .is_err()
    );

    let valid = json!({
        "schema_version":"1.0",
        "profile_match":{"status":"resolved","parent_profile_id":"profile:fixture"},
        "summary":{
            "events":1,
            "resolved_targets":1,
            "external_targets":0,
            "unresolved_targets":0,
            "redacted_values":1
        },
        "events":{
            "items":[{
                "id":"runtime-event:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "sequence":1,
                "dependency_kind":"imports",
                "source":{"status":"resolved","node_id":"node:a"},
                "target":{"status":"resolved","node_id":"node:b"},
                "count":1
            }],
            "returned_items":1,
            "total_items":1,
            "complete":true
        }
    });
    assert!(serde_json::from_value::<AgentRuntimeValidationResponse>(valid.clone()).is_ok());

    let mut missing_resolved_node = valid.clone();
    missing_resolved_node["events"]["items"][0]["target"] = json!({"status":"resolved"});
    assert!(
        serde_json::from_value::<AgentRuntimeValidationResponse>(missing_resolved_node).is_err()
    );
    let mut unresolved_with_node = valid.clone();
    unresolved_with_node["events"]["items"][0]["target"] =
        json!({"status":"unresolved","node_id":"node:b"});
    assert!(
        serde_json::from_value::<AgentRuntimeValidationResponse>(unresolved_with_node).is_err()
    );
    let mut summary_mismatch = valid.clone();
    summary_mismatch["summary"]["resolved_targets"] = json!(0);
    assert!(serde_json::from_value::<AgentRuntimeValidationResponse>(summary_mismatch).is_err());
    let mut page_mismatch = valid;
    page_mismatch["summary"]["events"] = json!(2);
    assert!(serde_json::from_value::<AgentRuntimeValidationResponse>(page_mismatch).is_err());
}

#[test]
fn issue_305_artifact_dtos_reject_unbounded_or_forged_wire_values() {
    let digest = "a".repeat(64);
    let snapshot_diff = json!({
        "schema_version":"depgraph-snapshot-diff-service-v1",
        "from_snapshot_id":SNAPSHOT_ID,
        "to_snapshot_id":SNAPSHOT_ID,
        "total_changes":0,
        "empty":true,
        "changes":[],
        "collection_digest":format!("snapshot-diff-collection:sha256:{digest}")
    });
    assert!(serde_json::from_value::<AgentSnapshotDiffResponse>(snapshot_diff.clone()).is_ok());
    for (field, value) in [
        ("schema_version", json!("1.0")),
        (
            "from_snapshot_id",
            json!(format!("snapshot:sha256:{}", "A".repeat(64))),
        ),
        ("collection_digest", json!(digest.clone())),
    ] {
        let mut invalid = snapshot_diff.clone();
        invalid[field] = value;
        assert!(
            serde_json::from_value::<AgentSnapshotDiffResponse>(invalid).is_err(),
            "snapshot diff accepted invalid {field}"
        );
    }
    let mut oversized_fields = snapshot_diff.clone();
    oversized_fields["total_changes"] = json!(1);
    oversized_fields["empty"] = json!(false);
    oversized_fields["changes"] = json!([{
        "record_type":"node",
        "change_type":"changed",
        "id":"node:a",
        "changed_fields":(0..=MAX_AGENT_CHANGED_FIELDS)
            .map(|index| format!("field_{index:03}"))
            .collect::<Vec<_>>()
    }]);
    assert!(
        serde_json::from_value::<AgentSnapshotDiffResponse>(oversized_fields).is_err(),
        "snapshot diff accepted an oversized changed_fields vector"
    );

    let policy = json!({
        "from_snapshot_id":SNAPSHOT_ID,
        "to_snapshot_id":SNAPSHOT_ID,
        "result_id":format!("policy-evaluation:sha256:{digest}"),
        "policy_config_digest":format!("policy-config:sha256:{digest}"),
        "passed":true,
        "exit_code":0,
        "api_changes":[],
        "violations":[],
        "annotations":[],
        "summary":{"errors":0,"warnings":0,"suppressed":0},
        "collection_digest":format!("policy-evaluation-collection:sha256:{digest}")
    });
    assert!(serde_json::from_value::<AgentPolicyEvaluationResponse>(policy.clone()).is_ok());
    for (field, value) in [
        (
            "result_id",
            json!(format!("policy-evaluation:sha256:{}", "0".repeat(63))),
        ),
        (
            "policy_config_digest",
            json!(format!("other:sha256:{digest}")),
        ),
        ("exit_code", json!(2)),
    ] {
        let mut invalid = policy.clone();
        invalid[field] = value;
        assert!(
            serde_json::from_value::<AgentPolicyEvaluationResponse>(invalid).is_err(),
            "policy response accepted invalid {field}"
        );
    }
    assert!(
        serde_json::from_value::<AgentPolicyViolation>(json!({
            "id":format!("policy-violation:sha256:{digest}"),
            "rule_id":"rule-a",
            "severity":"fatal",
            "message":"bounded message",
            "source_id":"node:a",
            "target_id":"node:b",
            "suppressed":false
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<AgentPolicyApiChange>(json!({
            "id":format!("policy-api-change:sha256:{digest}"),
            "rule_id":"rule-a",
            "kind":"added",
            "breaking":true,
            "changed_fields":[],
            "after_id":"node:b"
        }))
        .is_err(),
        "compatible addition accepted a forged breaking flag"
    );
    assert!(
        serde_json::from_value::<AgentPolicyAnnotation>(json!({
            "violation_id":format!("policy-violation:sha256:{digest}"),
            "rule_id":"rule-a",
            "level":"warning",
            "path":"../private.rs",
            "start_line":1,
            "start_column":1,
            "end_line":1,
            "end_column":2,
            "title":"policy warning",
            "message":"bounded message"
        }))
        .is_err()
    );

    let content = "{}";
    let content_digest = format!("{:x}", sha2::Sha256::digest(content.as_bytes()));
    let graph_export = json!({
        "schema_version":"depgraph-graph-export-service-v1",
        "snapshot_id":SNAPSHOT_ID,
        "format":"json",
        "media_type":"application/json",
        "content":content,
        "content_sha256":content_digest,
        "output_bytes":2,
        "node_count":0,
        "edge_count":0
    });
    assert!(serde_json::from_value::<AgentGraphExportResponse>(graph_export.clone()).is_ok());
    for (field, value) in [
        ("media_type", json!("text/vnd.graphviz")),
        ("content_sha256", json!(digest)),
        ("output_bytes", json!(3)),
        ("node_count", json!(50_001)),
    ] {
        let mut invalid = graph_export.clone();
        invalid[field] = value;
        assert!(
            serde_json::from_value::<AgentGraphExportResponse>(invalid).is_err(),
            "graph export accepted invalid {field}"
        );
    }
}

#[test]
fn issue_300_public_node_projection_has_exactly_four_fields() {
    let value = serde_json::to_value(node_summary()).expect("serialize node summary");
    let mut fields = value
        .as_object()
        .expect("node summary is an object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    fields.sort_unstable();
    assert_eq!(fields, ["display_name", "id", "kind", "locator"]);
    assert!(value.get("properties").is_none());
    assert!(value.get("path").is_none());
    assert!(value.get("repository_path").is_none());
}

#[test]
fn issue_300_current_snapshot_unavailable_is_a_success_shape() {
    let value = serde_json::to_value(
        AgentContext::new(
            parse("repo-1"),
            vec![AgentCapability::Read],
            AgentCurrentSnapshot::unavailable(),
        )
        .expect("empty context"),
    )
    .expect("serialize context");
    assert_eq!(value["snapshot"], json!({"available": false}));
    assert!(value.to_string().find('/').is_none());
}

#[test]
fn closed_dto_prohibition_corpus_rejects_arbitrary_and_sensitive_fields() {
    for forbidden in [
        json!({"metadata":{"owner":"agent"}}),
        json!({"properties":{"arbitrary":true}}),
        json!({"root":"/checkout"}),
        json!({"store_path":"/var/lib/depgraph/store"}),
    ] {
        let mut value = serde_json::to_value(node()).expect("serialize node");
        value
            .as_object_mut()
            .expect("node object")
            .extend(forbidden.as_object().expect("forbidden object").clone());
        assert!(
            serde_json::from_value::<AgentNode>(value).is_err(),
            "AgentNode accepted forbidden field {forbidden}"
        );
    }

    for field in ["detail", "raw", "raw_evidence_detail", "stderr"] {
        let mut value = serde_json::to_value(evidence()).expect("serialize evidence");
        value
            .as_object_mut()
            .expect("evidence object")
            .insert(field.to_owned(), json!("raw compiler output"));
        assert!(
            serde_json::from_value::<AgentEvidence>(value).is_err(),
            "AgentEvidence accepted forbidden field {field}"
        );
    }
}

#[test]
fn agent_locator_is_a_repository_relative_locator_not_an_absolute_path_escape_hatch() {
    assert_eq!(
        AgentLocator::parse("repo://src/lib.rs")
            .expect("repository-relative locator")
            .as_str(),
        "repo://src/lib.rs"
    );
    assert!(AgentLocator::parse("crate::dependency").is_ok());
    assert!(AgentLocator::parse("@scope/package").is_ok());

    for invalid in [
        "repo:///Users/alice/private",
        "repo://../private",
        "repo://C:/Windows/win.ini",
        "custom:/absolute/path",
        "custom:C:/Windows/win.ini",
        "custom:C:\\Windows\\win.ini",
        "custom://server/share",
        "C:/Windows/win.ini",
        "C:\\Windows\\win.ini",
        "C:secret",
        "custom:C:secret",
        "//server/share",
        "\\\\server\\share",
        "custom:file:/etc/passwd",
        "file:src/lib.rs",
        "opaque\nsecret",
        "repo://src\tsecret/lib.rs",
    ] {
        assert!(
            AgentLocator::parse(invalid).is_err(),
            "AgentLocator accepted non-portable locator {invalid:?}"
        );
        assert!(
            serde_json::from_value::<AgentLocator>(json!(invalid)).is_err(),
            "AgentLocator Serde accepted non-portable locator {invalid:?}"
        );
    }
}

#[test]
fn option_a_negotiation_preserves_baseline_and_uses_one_identity() {
    let accepted = operation();
    let baseline = DurableSubmitResult::negotiated(
        accepted.clone(),
        TasksNegotiation::Baseline,
        0,
        u64::MAX,
        0,
    )
    .expect("baseline does not require task timing");
    assert!(matches!(baseline, DurableSubmitResult::Baseline(_)));
    assert_eq!(baseline.operation_id().as_str(), OPERATION_ID);

    let task = DurableSubmitResult::negotiated(
        accepted,
        TasksNegotiation::Tasks,
        1_700_000_000_000,
        1_700_000_000_100,
        MIN_TASK_TTL_MS,
    )
    .expect("valid task timing");
    let DurableSubmitResult::Task(task) = task else {
        panic!("Tasks negotiation returned the baseline branch");
    };
    assert_eq!(task.task_id().as_str(), OPERATION_ID);
    assert_eq!(task.operation_id().as_str(), OPERATION_ID);
    assert_eq!(task.created_at_ms(), 1_700_000_000_000);
    assert_eq!(task.updated_at_ms(), 1_700_000_000_100);
    assert_eq!(task.ttl_ms(), MIN_TASK_TTL_MS);

    let recovery = operation().recovery().clone();
    assert_eq!(
        recovery.status(),
        depgraph_agent_contract::BaselineOperationTool::OperationGet
    );
    assert_eq!(
        recovery.result(),
        depgraph_agent_contract::BaselineOperationTool::OperationResult
    );
    assert_eq!(
        recovery.cancel(),
        depgraph_agent_contract::BaselineOperationTool::OperationCancel
    );
}

#[test]
fn operation_and_task_wire_invariants_fail_closed() {
    let mut baseline = serde_json::to_value(operation()).expect("serialize operation");
    baseline["status"] = json!("working");
    assert!(serde_json::from_value::<OperationAccepted>(baseline).is_err());

    let mut recovery = serde_json::to_value(operation()).expect("serialize operation");
    recovery["recovery"]["status"] = json!("operation_result");
    assert!(serde_json::from_value::<OperationAccepted>(recovery).is_err());

    let valid_task = json!({"resultType":"task","taskId":OPERATION_ID,"status":"working","createdAtMs":1000,"updatedAtMs":1001,"pollIntervalMs":TASK_POLL_INTERVAL_MS,"ttlMs":MIN_TASK_TTL_MS});
    assert!(serde_json::from_value::<TaskAccepted>(valid_task.clone()).is_ok());
    for invalid in [
        ("pollIntervalMs", json!(TASK_POLL_INTERVAL_MS + 1)),
        ("ttlMs", json!(MIN_TASK_TTL_MS - 1)),
        ("ttlMs", json!(MAX_TASK_TTL_MS + 1)),
        ("updatedAtMs", json!(999)),
        ("updatedAtMs", json!(1000 + MIN_TASK_TTL_MS + 1)),
    ] {
        let mut task = valid_task.clone();
        task[invalid.0] = invalid.1;
        assert!(
            serde_json::from_value::<TaskAccepted>(task).is_err(),
            "TaskAccepted accepted invalid {}",
            invalid.0
        );
    }
}

#[test]
fn agent_operation_is_closed_and_validates_status_progress_and_timestamps() {
    let valid = json!({
        "operation_id": OPERATION_ID,
        "status": "running",
        "progress": {"completed_units": 2, "total_units": 4},
        "timestamps": {"created_at_ms": 1000, "updated_at_ms": 1100},
        "retention": {"execution_deadline_ms": 2000, "retain_until_ms": 3000}
    });
    let operation = serde_json::from_value::<AgentOperation>(valid.clone()).unwrap();
    assert_eq!(operation.operation_id().as_str(), OPERATION_ID);
    assert_eq!(operation.status(), AgentOperationStatus::Running);
    assert_eq!(operation.progress().completed_units(), 2);
    assert_eq!(operation.progress().total_units(), 4);
    assert_eq!(operation.timestamps().created_at_ms(), 1000);
    assert_eq!(operation.timestamps().updated_at_ms(), 1100);
    assert_eq!(operation.timestamps().terminal_at_ms(), None);
    assert_eq!(operation.retention().execution_deadline_ms(), Some(2000));
    assert_eq!(operation.retention().retain_until_ms(), Some(3000));

    let mut unknown = valid.clone();
    unknown["journal"] = json!({"lease": "must-not-be-public"});
    assert!(serde_json::from_value::<AgentOperation>(unknown).is_err());

    for invalid in [
        json!({
            "operation_id": OPERATION_ID,
            "status": "completed",
            "progress": {"completed_units": 3, "total_units": 4},
            "timestamps": {"created_at_ms": 1000, "updated_at_ms": 1100, "terminal_at_ms": 1100},
            "retention": {"execution_deadline_ms": 2000, "retain_until_ms": 3000}
        }),
        json!({
            "operation_id": OPERATION_ID,
            "status": "failed",
            "progress": {"completed_units": 2, "total_units": 4},
            "timestamps": {"created_at_ms": 1000, "updated_at_ms": 1100},
            "retention": {"execution_deadline_ms": 2000, "retain_until_ms": 3000}
        }),
        json!({
            "operation_id": OPERATION_ID,
            "status": "running",
            "progress": {"completed_units": 2, "total_units": 4},
            "timestamps": {"created_at_ms": 1000, "updated_at_ms": 1100, "terminal_at_ms": 1100},
            "retention": {"execution_deadline_ms": 2000, "retain_until_ms": 3000}
        }),
        json!({
            "operation_id": OPERATION_ID,
            "status": "running",
            "progress": {"completed_units": 5, "total_units": 4},
            "timestamps": {"created_at_ms": 1000, "updated_at_ms": 1100},
            "retention": {"execution_deadline_ms": 2000, "retain_until_ms": 3000}
        }),
        json!({
            "operation_id": OPERATION_ID,
            "status": "running",
            "progress": {"completed_units": 2, "total_units": 4},
            "timestamps": {"created_at_ms": 1200, "updated_at_ms": 1100},
            "retention": {"execution_deadline_ms": 2000, "retain_until_ms": 3000}
        }),
    ] {
        assert!(serde_json::from_value::<AgentOperation>(invalid).is_err());
    }
}

#[test]
fn unbounded_scan_operation_requires_v2_and_terminal_retention_is_finite() {
    let running = json!({
        "operation_contract_version":"depgraph-operation-v2",
        "operation_id":OPERATION_ID,"status":"running",
        "progress":{"completed_units":2,"total_units":4},
        "timestamps":{"created_at_ms":1000,"updated_at_ms":7_201_000},
        "retention":{"execution_deadline_ms":null,"retain_until_ms":null}
    });
    let operation: AgentOperation = serde_json::from_value(running.clone()).unwrap();
    assert_eq!(operation.retention().execution_deadline_ms(), None);
    assert_eq!(operation.retention().retain_until_ms(), None);
    assert_eq!(serde_json::to_value(operation).unwrap(), running);
    let mut legacy = running.clone();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("operation_contract_version");
    assert!(serde_json::from_value::<AgentOperation>(legacy).is_err());
    let mut completed = running;
    completed["status"] = json!("completed");
    completed["progress"]["completed_units"] = json!(4);
    completed["timestamps"]["terminal_at_ms"] = json!(7_201_000);
    assert!(serde_json::from_value::<AgentOperation>(completed.clone()).is_err());
    completed["retention"]["retain_until_ms"] = json!(612_001_000);
    let terminal: AgentOperation = serde_json::from_value(completed.clone()).unwrap();
    assert_eq!(serde_json::to_value(terminal).unwrap(), completed);
}

#[test]
fn typed_error_category_is_derived_and_deserialization_cannot_forge_it() {
    let cases = [
        (AgentErrorCode::InvalidArgument, AgentErrorCategory::Input),
        (
            AgentErrorCode::InvalidRepositoryPath,
            AgentErrorCategory::Input,
        ),
        (
            AgentErrorCode::SnapshotNotFound,
            AgentErrorCategory::NotFound,
        ),
        (AgentErrorCode::SnapshotMismatch, AgentErrorCategory::Input),
        (
            AgentErrorCode::SnapshotWorktreeMismatch,
            AgentErrorCategory::Input,
        ),
        (AgentErrorCode::QueryRejected, AgentErrorCategory::Resource),
        (AgentErrorCode::CursorInvalid, AgentErrorCategory::Input),
        (AgentErrorCode::CursorMismatch, AgentErrorCategory::Input),
        (
            AgentErrorCode::CapabilityDenied,
            AgentErrorCategory::Authorization,
        ),
        (AgentErrorCode::NotFound, AgentErrorCategory::NotFound),
        (AgentErrorCode::Conflict, AgentErrorCategory::Conflict),
        (
            AgentErrorCode::ResourceExhausted,
            AgentErrorCategory::Resource,
        ),
        (AgentErrorCode::OperationNotReady, AgentErrorCategory::State),
        (
            AgentErrorCode::IdempotencyConflict,
            AgentErrorCategory::Conflict,
        ),
        (AgentErrorCode::Cancelled, AgentErrorCategory::Cancelled),
        (
            AgentErrorCode::IntegrityFailure,
            AgentErrorCategory::Integrity,
        ),
        (AgentErrorCode::Internal, AgentErrorCategory::Internal),
    ];
    for (code, category) in cases {
        assert_eq!(code.category(), category);
        assert_eq!(
            AgentError::new(code, false, AgentRemediation::ContactOperator, None).category(),
            category
        );
    }

    let mut forged = serde_json::to_value(error()).expect("serialize error");
    forged["category"] = json!("internal");
    assert!(serde_json::from_value::<AgentError>(forged).is_err());

    let details = [
        AgentErrorDetails::RequiredCapability {
            capability: AgentCapability::RepositoryWrite,
        },
        AgentErrorDetails::resource_limit(AgentResourceLimit::PageItems, u64::from(MAX_PAGE_ITEMS)),
        AgentErrorDetails::ResourceLimit {
            limit: AgentResourceLimit::TraversalItems,
            maximum: 1,
            observed: Some(1),
            argument: Some(parse("max_traversal")),
        },
        AgentErrorDetails::Operation {
            operation_id: parse(OPERATION_ID),
        },
        AgentErrorDetails::Repository {
            available_repository_ids: AgentRepositoryIds::single(parse("repo-1")),
        },
        AgentErrorDetails::argument(Some("selector"), AgentArgumentReason::NoMatchingNode),
        AgentErrorDetails::argument(None, AgentArgumentReason::UnknownArgument),
        AgentErrorDetails::QueryDiagnostic {
            argument: AgentQueryArgument::Query,
            code: parse("query_keyword_expected"),
            class: AgentQueryFailureClass::Syntax,
            clause: parse("match"),
            token_class: parse("identifier"),
            line: 1,
            column: 1,
            byte_offset: 0,
        },
    ];
    for detail in details {
        let round_trip = serde_json::from_value::<AgentErrorDetails>(
            serde_json::to_value(&detail).expect("serialize typed details"),
        )
        .expect("deserialize typed details");
        assert_eq!(round_trip, detail);
    }
}

#[test]
fn issue_565_error_details_extend_v1_without_changing_existing_wire_forms() {
    // A v1 resource_limit without the optional fields keeps its exact bytes.
    let legacy = json!({"kind": "resource_limit", "limit": "page_items", "maximum": 1000});
    let decoded = serde_json::from_value::<AgentErrorDetails>(legacy.clone())
        .expect("legacy resource_limit stays valid");
    assert_eq!(
        decoded,
        AgentErrorDetails::resource_limit(AgentResourceLimit::PageItems, 1000)
    );
    assert_eq!(serde_json::to_value(&decoded).unwrap(), legacy);

    assert_eq!(
        serde_json::to_value(AgentErrorDetails::ResourceLimit {
            limit: AgentResourceLimit::TraversalItems,
            maximum: 50_000,
            observed: Some(50_000),
            argument: Some(parse("max_traversal")),
        })
        .unwrap(),
        json!({
            "kind": "resource_limit",
            "limit": "traversal_items",
            "maximum": 50_000,
            "observed": 50_000,
            "argument": "max_traversal"
        })
    );
    assert_eq!(
        serde_json::to_value(AgentErrorDetails::argument(
            Some("selector"),
            AgentArgumentReason::NoMatchingNode
        ))
        .unwrap(),
        json!({"kind": "argument", "argument": "selector", "reason": "no_matching_node"})
    );
    // An unknown argument is never named, and a name outside the token
    // contract degrades to an unnamed argument instead of echoing it.
    for argument in [None, Some("Bearer secret"), Some("/abs/path")] {
        assert_eq!(
            serde_json::to_value(AgentErrorDetails::argument(
                argument,
                AgentArgumentReason::UnknownArgument
            ))
            .unwrap(),
            json!({"kind": "argument", "reason": "unknown_argument"})
        );
    }
    for hostile in [
        json!({"kind": "argument", "reason": "missing", "extra": 1}),
        json!({"kind": "argument", "argument": "Selector", "reason": "missing"}),
        json!({"kind": "argument", "reason": "not_a_reason"}),
        json!({"kind": "resource_limit", "limit": "page_items", "maximum": 1, "argument": "x y"}),
        json!({"kind": "query_diagnostic", "argument": "query", "code": "query_keyword_expected"}),
    ] {
        assert!(
            serde_json::from_value::<AgentErrorDetails>(hostile.clone()).is_err(),
            "{hostile}"
        );
    }
}

#[test]
fn issue_540_repository_ids_are_bounded_unique_and_canonically_ordered() {
    let ids = |count: usize| {
        (0..count)
            .map(|index| parse::<LogicalRepositoryId>(&format!("repo-{index:03}")))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        AgentRepositoryIds::new(Vec::new()),
        Err(ContractBuildError::RepositorySet)
    );
    assert_eq!(
        AgentRepositoryIds::new(ids(MAX_AGENT_REPOSITORY_ITEMS + 1)),
        Err(ContractBuildError::RepositorySet)
    );
    let maximum = AgentRepositoryIds::new(ids(MAX_AGENT_REPOSITORY_ITEMS)).expect("maximum ids");
    assert_eq!(maximum.as_slice().len(), MAX_AGENT_REPOSITORY_ITEMS);
    let canonical = AgentRepositoryIds::new(vec![parse("web"), parse("api"), parse("web")])
        .expect("constructor canonicalizes");
    assert_eq!(
        serde_json::to_value(&canonical).expect("serialize ids"),
        json!(["api", "web"])
    );

    for forged in [
        json!({"kind":"repository","available_repository_ids":[]}),
        json!({"kind":"repository","available_repository_ids":["web","api"]}),
        json!({"kind":"repository","available_repository_ids":["web","web"]}),
        json!({"kind":"repository","available_repository_ids":["/abs/root"]}),
        json!({"kind":"repository","available_repository_ids":ids(MAX_AGENT_REPOSITORY_ITEMS + 1)}),
        json!({"kind":"repository"}),
    ] {
        assert!(
            serde_json::from_value::<AgentErrorDetails>(forged.clone()).is_err(),
            "accepted forged repository details: {forged}"
        );
    }
    let envelope = ErrorEnvelope::new(parse("web"), repository_error());
    let round_trip = serde_json::from_value::<ErrorEnvelope>(
        serde_json::to_value(&envelope).expect("serialize envelope"),
    )
    .expect("deserialize envelope");
    assert_eq!(round_trip, envelope);
    assert_eq!(
        round_trip.error().details(),
        Some(&AgentErrorDetails::Repository {
            available_repository_ids: AgentRepositoryIds::single(parse("repo-1")),
        })
    );
}

#[test]
fn issue_540_repository_list_is_bounded_unique_and_omits_host_paths() {
    assert_eq!(
        AgentRepositoryList::new(Vec::new()),
        Err(ContractBuildError::RepositorySet)
    );
    assert_eq!(
        AgentRepositoryList::new(vec![repository_summary("a"), repository_summary("a")]),
        Err(ContractBuildError::RepositorySet)
    );
    let too_many = (0..=MAX_AGENT_REPOSITORY_ITEMS)
        .map(|index| repository_summary(&format!("repo-{index:03}")))
        .collect::<Vec<_>>();
    assert_eq!(
        AgentRepositoryList::new(too_many),
        Err(ContractBuildError::RepositorySet)
    );
    let ordered =
        AgentRepositoryList::new(vec![repository_summary("web"), repository_summary("api")])
            .expect("constructor orders repositories");
    let ids = ordered
        .repositories()
        .iter()
        .map(|summary| summary.repository_id().as_str())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["api", "web"]);

    let value = serde_json::to_value(repository_list()).expect("serialize list");
    assert_eq!(value["repositories"][0]["repository_id"], "repo-1");
    assert_eq!(value["repositories"][0]["snapshot"]["available"], true);
    for forbidden in ["root", "path", "store", "repository_path"] {
        assert!(value["repositories"][0].get(forbidden).is_none());
    }
    let mut unordered = serde_json::to_value(&ordered).expect("serialize ordered list");
    unordered["repositories"]
        .as_array_mut()
        .expect("repositories array")
        .reverse();
    assert!(serde_json::from_value::<AgentRepositoryList>(unordered).is_err());
    assert!(serde_json::from_value::<AgentRepositoryList>(json!({"repositories": []})).is_err());
    let mut with_root = serde_json::to_value(repository_list()).expect("serialize list");
    with_root["repositories"][0]["root"] = json!("/home/user/repository");
    assert!(serde_json::from_value::<AgentRepositoryList>(with_root).is_err());
}

#[test]
fn page_bounds_counts_and_cursor_invariants_fail_closed() {
    assert_eq!(PageSize::default().get(), 100);
    assert_eq!(PageByteLimit::default().get(), 1_048_576);
    assert_eq!(PageSize::new(1).expect("minimum").get(), 1);
    assert_eq!(
        PageSize::new(MAX_PAGE_ITEMS).expect("maximum").get(),
        MAX_PAGE_ITEMS
    );
    assert_eq!(PageSize::new(0), Err(ContractBuildError::PageSize));
    assert_eq!(
        PageSize::new(MAX_PAGE_ITEMS + 1),
        Err(ContractBuildError::PageSize)
    );
    assert_eq!(
        PageByteLimit::new(0),
        Err(ContractBuildError::PageByteLimit)
    );
    assert_eq!(
        PageByteLimit::new(MAX_PAGE_BYTES + 1),
        Err(ContractBuildError::PageByteLimit)
    );

    let maximum = vec![(); usize::from(MAX_PAGE_ITEMS)];
    assert_eq!(
        Page::new(maximum, u64::from(MAX_PAGE_ITEMS), true, None)
            .expect("maximum page")
            .returned_items(),
        MAX_PAGE_ITEMS
    );
    assert_eq!(
        Page::new(vec![(); usize::from(MAX_PAGE_ITEMS) + 1], 2_000, true, None),
        Err(ContractBuildError::TooManyPageItems)
    );
    assert_eq!(
        Page::new(vec![(), ()], 1, true, None),
        Err(ContractBuildError::PageTotal)
    );
    assert_eq!(
        Page::<()>::new(vec![], 0, true, Some(parse("next"))),
        Err(ContractBuildError::CompletePageCursor)
    );
    assert_eq!(
        Page::<()>::new(vec![], 1, false, None),
        Err(ContractBuildError::IncompletePageCursor)
    );
    assert_eq!(
        Page::<()>::new(vec![], 1, false, Some(parse("next")))
            .expect("incomplete page with cursor")
            .next_cursor()
            .expect("continuation cursor")
            .as_str(),
        "next"
    );

    let count_mismatch = json!({"items":[null],"returned_items":0,"total_items":1,"complete":true});
    assert!(serde_json::from_value::<Page<()>>(count_mismatch).is_err());
    let complete_cursor =
        json!({"items":[],"returned_items":0,"total_items":1,"complete":true,"next_cursor":"next"});
    assert!(serde_json::from_value::<Page<()>>(complete_cursor).is_err());
    let incomplete_without_cursor =
        json!({"items":[],"returned_items":0,"total_items":1,"complete":false});
    assert!(serde_json::from_value::<Page<()>>(incomplete_without_cursor).is_err());

    let request = PageRequest::new(
        PageSize::new(25).expect("page size"),
        PageByteLimit::new(4_096).expect("page bytes"),
        Some(parse("cursor_1~part-2")),
    );
    assert_eq!(request.max_items().get(), 25);
    assert_eq!(request.max_bytes().get(), 4_096);
    assert_eq!(
        request.cursor().expect("cursor").as_str(),
        "cursor_1~part-2"
    );
    for invalid in ["", "has/slash", "has=padding", "white space"] {
        assert!(
            Cursor::parse(invalid).is_err(),
            "cursor {invalid:?} was accepted"
        );
    }
}

#[test]
fn repository_paths_reject_non_portable_and_escaping_forms() {
    for valid in ["src/lib.rs", ".git/config", "console", "com10.log"] {
        assert!(
            RepositoryRelativePath::parse(valid).is_ok(),
            "portable path {valid:?} was rejected"
        );
    }
    let invalid = [
        ("POSIX absolute", "/etc/passwd"),
        ("dot traversal", "./src/lib.rs"),
        ("parent traversal", "src/../secret"),
        ("bare parent", ".."),
        ("backslash", r"src\lib.rs"),
        ("Windows drive absolute", "C:/Windows/win.ini"),
        ("Windows drive relative", "C:Windows/win.ini"),
        ("Windows drive backslash", r"C:\Windows\win.ini"),
        ("UNC", r"\\server\share\file"),
        ("verbatim UNC", r"\\?\UNC\server\share\file"),
        ("ADS", "public.txt:private"),
        ("nested ADS", "nested/public.txt:private"),
        ("reserved CON", "CON"),
        ("reserved NUL extension", "nested/nul.txt"),
        ("reserved COM", "nested/Com1.log"),
        ("reserved LPT", "nested/LPT9"),
    ];
    for (case, path) in invalid {
        assert!(
            RepositoryRelativePath::parse(path).is_err(),
            "{case} path {path:?} was accepted"
        );
        assert!(
            serde_json::from_value::<RepositoryRelativePath>(json!(path)).is_err(),
            "{case} path {path:?} crossed serde"
        );
    }
}

fn changed_set_sample() -> depgraph_agent_contract::AgentImpactOutput {
    serde_json::from_value(json!({
        "mode": "changed_set", "changed_paths": 2, "mapped_nodes": 1, "unmapped_count": 1,
        "impacts": {
            "items": [{
                "node": node(), "depth": 0, "dependency_path": [],
                "changed_node_id": "node:src", "changed_paths": ["src/lib.rs"]
            }],
            "returned_items": 1, "total_items": 1, "complete": true
        }
    }))
    .expect("変更集合の応答")
}

#[test]
fn changed_set_rejects_unknown_fields_unsafe_paths_and_inconsistent_paths() {
    let sample = json!(changed_set_sample());
    for (field, value) in [
        ("changed_paths", json!(["/private/source"])),
        ("changed_node_id", json!("node:other")),
        ("depth", json!(1)),
        ("properties", json!({})),
    ] {
        let mut invalid = sample.clone();
        invalid["impacts"]["items"][0][field] = value;
        assert!(
            serde_json::from_value::<depgraph_agent_contract::AgentImpactOutput>(invalid).is_err(),
            "{field}"
        );
    }
    let mut invalid = sample;
    invalid["root"] = json!(node());
    assert!(serde_json::from_value::<depgraph_agent_contract::AgentImpactOutput>(invalid).is_err());
}

fn contract_samples() -> Value {
    let repository_id: LogicalRepositoryId = parse("repo-1");
    let snapshot_id: SnapshotId = parse(SNAPSHOT_ID);
    let agent_operation = AgentOperation::new(
        parse(OPERATION_ID),
        AgentOperationStatus::Running,
        1,
        2,
        1_700_000_000_000,
        1_700_000_000_100,
        None,
        1_700_000_060_000,
        1_700_604_860_000,
    )
    .expect("sample Agent operation");
    let page = Page::new(vec![node()], 2, false, Some(parse("cursor-2"))).expect("sample page");
    let success = SuccessEnvelope::new(repository_id.clone(), Some(snapshot_id.clone()), node());
    let error_envelope = ErrorEnvelope::new(repository_id.clone(), error());
    let baseline = DurableSubmitResult::baseline(operation());
    let task = DurableSubmitResult::negotiated(
        operation(),
        TasksNegotiation::Tasks,
        1_700_000_000_000,
        1_700_000_000_100,
        MIN_TASK_TTL_MS,
    )
    .expect("sample task");
    json!({
        "agent_dependencies_response": AgentDependenciesResponse::new(
            node(),
            AgentDependencyDirection::Outgoing,
            false,
            true,
            1,
            Page::new(vec![edge()], 1, true, None).expect("sample dependency page"),
        ).expect("sample dependency response"),
        "agent_dependencies_summary_response": dependencies_summary_response(),
        "agent_dependency_paths_response": dependency_paths_response(),
        "agent_build_outcome": build_outcome(),
        "agent_edge": edge(),
        "agent_evidence": evidence(),
        "agent_evidence_import": evidence_with_import(),
        "agent_impact": impact(),
        "agent_changed_set": changed_set_sample(),
        "agent_impact_response": impact_response(),
        "agent_cycle": cycle(),
        "agent_unresolved": unresolved(),
        "agent_node": node(),
        "agent_node_summary": node_summary(),
        "agent_operation": agent_operation,
        "agent_path_response": AgentPathResponse::new(
            node(), dependency_node(), true, 1, vec![path_step()]
        ).expect("sample path response"),
        "agent_path_step": path_step(),
        "agent_query_row": query_row(),
        "agent_runtime_validation": runtime_validation(),
        "agent_context": context(),
        "agent_repository_list": repository_list(),
        "agent_named_snapshot": named_snapshot(),
        "agent_site": site(),
        "agent_snapshot": AgentSnapshot::available(snapshot_id, Some(parse("baseline"))),
        "common_request": CommonRequest::new(repository_id.clone()),
        "durable_submit_baseline": baseline,
        "durable_submit_task": task,
        "error_envelope": error_envelope,
        "error_envelope_repository": ErrorEnvelope::new(repository_id.clone(), repository_error()),
        "page": page,
        "page_request": PageRequest::new(
            PageSize::new(25).expect("sample page size"),
            PageByteLimit::new(4096).expect("sample byte limit"),
            Some(parse("cursor-1")),
        ),
        "snapshot_selectors": [
            SnapshotSelector::parse("current").expect("current selector"),
            SnapshotSelector::parse("baseline").expect("name selector"),
            SnapshotSelector::parse(SNAPSHOT_ID).expect("id selector"),
        ],
        "source_span": source_span(),
        "success_envelope": success,
    })
}

#[test]
fn canonical_contract_samples_match_the_golden_exactly() {
    let actual = canonical_json_bytes(&contract_samples()).expect("canonical samples");
    if std::env::var_os("DEPGRAPH_UPDATE_CONTRACT_GOLDEN").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/depgraph-mcp-tools-v1.contract.golden.json"
            ),
            &actual,
        )
        .expect("update contract golden");
    }
    let expected = include_bytes!("fixtures/depgraph-mcp-tools-v1.contract.golden.json");
    assert_eq!(
        std::str::from_utf8(&actual).expect("canonical JSON is UTF-8"),
        std::str::from_utf8(expected).expect("golden JSON is UTF-8")
    );
    assert!(
        !expected.ends_with(b"\n"),
        "canonical golden has no trailing LF"
    );
}

#[test]
fn accepted_operation_status_is_the_closed_queued_value() {
    let value = serde_json::to_value(AcceptedOperationStatus::Queued).expect("serialize status");
    assert_eq!(value, json!("queued"));
}

// Issue #542: dependency list output granularity contracts.

fn heuristic_edge() -> AgentEdge {
    AgentEdge::new(
        parse("edge:import-2"),
        parse("node:src"),
        parse("node:other"),
        parse("calls"),
        AgentPhase::Semantic,
        AgentResolutionStatus::Resolved,
        AgentPrecision::Heuristic,
        parse("profile:default"),
        None,
        Some(parse("cfg(test)")),
        Vec::new(),
    )
    .expect("bounded edge")
}

fn dependencies_summary_response() -> AgentDependenciesSummaryResponse {
    let edges = [edge(), heuristic_edge()];
    let common = AgentEdgeCommon::from_edges(&edges);
    let items = edges
        .iter()
        .map(|edge| AgentEdgeSummary::project(edge, &common))
        .collect::<Vec<_>>();
    AgentDependenciesSummaryResponse::new(
        node(),
        AgentDependencyDirection::Outgoing,
        false,
        true,
        2,
        common,
        Page::new(items, 2, true, None).expect("summary page"),
    )
    .expect("summary response")
}

fn dependency_path() -> AgentDependencyPath {
    AgentDependencyPath::new(
        AgentDependencyEndpoint::Path(parse("src/lib.rs")),
        AgentDependencyEndpoint::Id(parse("node:external")),
        parse("imports"),
    )
}

fn dependency_paths_response() -> AgentDependencyPathsResponse {
    AgentDependencyPathsResponse::new(
        node(),
        AgentDependencyDirection::Incoming,
        true,
        true,
        3,
        Page::new(vec![dependency_path()], 1, true, None).expect("paths page"),
    )
    .expect("paths response")
}

#[test]
fn issue_542_dependency_detail_dtos_reject_unknown_fields() {
    let summary = serde_json::to_value(dependencies_summary_response()).expect("summary");
    assert_unknown_field_rejected::<AgentDependenciesSummaryResponse>(
        "AgentDependenciesSummaryResponse",
        summary.clone(),
    );
    assert_unknown_field_rejected::<AgentEdgeCommon>("AgentEdgeCommon", summary["common"].clone());
    assert_unknown_field_rejected::<AgentEdgeSummary>(
        "AgentEdgeSummary",
        summary["edges"]["items"][0].clone(),
    );
    let paths = serde_json::to_value(dependency_paths_response()).expect("paths");
    assert_unknown_field_rejected::<AgentDependencyPathsResponse>(
        "AgentDependencyPathsResponse",
        paths.clone(),
    );
    assert_unknown_field_rejected::<AgentDependencyPath>(
        "AgentDependencyPath",
        paths["paths"]["items"][0].clone(),
    );
    assert_unknown_field_rejected::<AgentDependenciesOutput>(
        "AgentDependenciesOutput::Summary",
        summary,
    );
    assert_unknown_field_rejected::<AgentDependenciesOutput>(
        "AgentDependenciesOutput::Paths",
        paths,
    );
    assert_unknown_field_rejected::<AgentDependenciesOutput>(
        "AgentDependenciesOutput::Full",
        serde_json::to_value(
            AgentDependenciesResponse::new(
                node(),
                AgentDependencyDirection::Outgoing,
                false,
                true,
                1,
                Page::new(vec![edge()], 1, true, None).expect("page"),
            )
            .expect("full response"),
        )
        .expect("full"),
    );
}

#[test]
fn issue_542_summary_shape_keeps_each_shared_field_in_exactly_one_place() {
    let value = serde_json::to_value(dependencies_summary_response()).expect("summary");
    assert_eq!(value["detail"], "summary");
    assert_eq!(
        value["common"],
        json!({"phase":"semantic","resolution_status":"resolved","profile_id":"profile:default","condition":"cfg(test)"})
    );
    assert_eq!(
        value["edges"]["items"][0],
        json!({"id":"edge:import-1","source_id":"node:src","target_id":"node:dependency","kind":"imports","precision":"exact","site_id":"site:import-1","evidence_count":1})
    );
    let round_trip: AgentDependenciesSummaryResponse =
        serde_json::from_value(value.clone()).expect("summary round trip");
    assert_eq!(round_trip, dependencies_summary_response());

    let mut repeated = value.clone();
    repeated["edges"]["items"][0]["phase"] = json!("semantic");
    assert!(
        serde_json::from_value::<AgentDependenciesSummaryResponse>(repeated).is_err(),
        "a field hoisted into common must not repeat per edge"
    );
    let mut missing = value.clone();
    missing["edges"]["items"][0]
        .as_object_mut()
        .unwrap()
        .remove("precision");
    assert!(
        serde_json::from_value::<AgentDependenciesSummaryResponse>(missing).is_err(),
        "a field absent from common must be present per edge"
    );
    let mut oversized = value;
    oversized["edges"]["items"][0]["evidence_count"] = json!(MAX_AGENT_EVIDENCE_ITEMS + 1);
    assert!(serde_json::from_value::<AgentDependenciesSummaryResponse>(oversized).is_err());
}

#[test]
fn issue_542_path_endpoints_carry_exactly_one_of_path_or_id() {
    let value = serde_json::to_value(dependency_path()).expect("path");
    assert_eq!(
        value,
        json!({"source_path":"src/lib.rs","target_id":"node:external","kind":"imports"})
    );
    for invalid in [
        json!({"source_path":"src/lib.rs","source_id":"node:src","target_id":"node:x","kind":"imports"}),
        json!({"target_id":"node:x","kind":"imports"}),
        json!({"source_path":"src/lib.rs","kind":"imports"}),
        json!({"source_path":"/abs/lib.rs","target_id":"node:x","kind":"imports"}),
    ] {
        assert!(
            serde_json::from_value::<AgentDependencyPath>(invalid.clone()).is_err(),
            "accepted {invalid}"
        );
    }
}

#[test]
fn issue_542_dependency_output_deserializes_each_detail_to_one_variant() {
    let full = AgentDependenciesResponse::new(
        node(),
        AgentDependencyDirection::Outgoing,
        false,
        true,
        1,
        Page::new(vec![edge()], 1, true, None).expect("page"),
    )
    .expect("full response");
    for (output, detail) in [
        (
            AgentDependenciesOutput::Full(full.clone()),
            AgentDependencyDetail::Full,
        ),
        (
            AgentDependenciesOutput::Summary(dependencies_summary_response()),
            AgentDependencyDetail::Summary,
        ),
        (
            AgentDependenciesOutput::Paths(dependency_paths_response()),
            AgentDependencyDetail::Paths,
        ),
    ] {
        let value = serde_json::to_value(&output).expect("serialize output");
        let parsed: AgentDependenciesOutput =
            serde_json::from_value(value).expect("deserialize output");
        assert_eq!(parsed.detail(), detail);
        assert_eq!(parsed, output);
    }
    assert_eq!(
        serde_json::to_value(AgentDependenciesOutput::Full(full.clone())).unwrap(),
        serde_json::to_value(&full).unwrap(),
        "full output keeps the legacy bytes without a detail field"
    );
    let mut tagged_full = serde_json::to_value(&full).unwrap();
    tagged_full["detail"] = json!("full");
    assert!(serde_json::from_value::<AgentDependenciesOutput>(tagged_full).is_err());
    let mut summary_as_paths = serde_json::to_value(dependencies_summary_response()).unwrap();
    summary_as_paths["detail"] = json!("paths");
    assert!(serde_json::from_value::<AgentDependenciesOutput>(summary_as_paths).is_err());
    assert_eq!(
        serde_json::to_value(AgentDependencyDetail::default()).unwrap(),
        json!("full")
    );
}

// Issue #566: agent_edges_list output granularity contracts.

fn edges_summary_response() -> AgentEdgesSummaryResponse {
    let (common, items) = AgentEdgesSummaryResponse::project_items(&[edge(), heuristic_edge()]);
    AgentEdgesSummaryResponse::new(
        common,
        Page::new(items, 2, true, None).expect("summary page"),
    )
    .expect("summary response")
}

#[test]
fn issue_566_edges_summary_hoists_page_shared_fields_and_drops_evidence() {
    let value = serde_json::to_value(edges_summary_response()).expect("summary");
    assert_eq!(value["detail"], "summary");
    assert_eq!(
        value["common"],
        json!({"phase":"semantic","resolution_status":"resolved","profile_id":"profile:default","condition":"cfg(test)"})
    );
    assert_eq!(
        value["edges"]["items"][0],
        json!({"id":"edge:import-1","source_id":"node:src","target_id":"node:dependency","kind":"imports","precision":"exact","site_id":"site:import-1","evidence_count":1})
    );
    assert!(value["edges"]["items"][0].get("evidence").is_none());
    let round_trip: AgentEdgesSummaryResponse =
        serde_json::from_value(value.clone()).expect("summary round trip");
    assert_eq!(round_trip, edges_summary_response());

    assert_unknown_field_rejected::<AgentEdgesSummaryResponse>(
        "AgentEdgesSummaryResponse",
        value.clone(),
    );
    let mut repeated = value.clone();
    repeated["edges"]["items"][0]["phase"] = json!("semantic");
    assert!(
        serde_json::from_value::<AgentEdgesSummaryResponse>(repeated).is_err(),
        "a field hoisted into common must not repeat per edge"
    );
    let mut missing = value;
    missing["edges"]["items"][0]
        .as_object_mut()
        .unwrap()
        .remove("precision");
    assert!(
        serde_json::from_value::<AgentEdgesSummaryResponse>(missing).is_err(),
        "a field absent from common must be present per edge"
    );
}

#[test]
fn issue_566_edges_output_deserializes_each_detail_to_one_variant() {
    let full = Page::new(vec![edge()], 1, true, None).expect("page");
    for (output, detail) in [
        (AgentEdgesOutput::Full(full.clone()), AgentEdgeDetail::Full),
        (
            AgentEdgesOutput::Summary(edges_summary_response()),
            AgentEdgeDetail::Summary,
        ),
        (
            AgentEdgesOutput::Summary(
                AgentEdgesSummaryResponse::new(
                    AgentEdgeCommon::default(),
                    Page::new(Vec::new(), 0, true, None).expect("empty page"),
                )
                .expect("empty summary"),
            ),
            AgentEdgeDetail::Summary,
        ),
    ] {
        let value = serde_json::to_value(&output).expect("serialize output");
        let parsed: AgentEdgesOutput = serde_json::from_value(value).expect("deserialize output");
        assert_eq!(parsed.detail(), detail);
        assert_eq!(parsed, output);
    }
    assert_eq!(
        serde_json::to_value(AgentEdgesOutput::Full(full.clone())).unwrap(),
        serde_json::to_value(&full).unwrap(),
        "full output keeps the legacy page bytes without a detail field"
    );
    let mut tagged_full = serde_json::to_value(&full).unwrap();
    tagged_full["detail"] = json!("full");
    assert!(serde_json::from_value::<AgentEdgesOutput>(tagged_full).is_err());
    let mut summary_as_paths = serde_json::to_value(edges_summary_response()).unwrap();
    summary_as_paths["detail"] = json!("paths");
    assert!(serde_json::from_value::<AgentEdgesOutput>(summary_as_paths).is_err());
    assert_eq!(
        serde_json::to_value(AgentEdgeDetail::default()).unwrap(),
        json!("full")
    );
}

// Issue #544: import evidence carries the specifier and the imported binding.

#[test]
fn evidence_without_import_keeps_the_legacy_bytes() {
    let value = serde_json::to_value(evidence()).expect("serialize evidence");
    assert!(value.get("import").is_none());
    assert_eq!(
        value,
        json!({
            "kind":"semantic",
            "extractor":"rust-analyzer",
            "extractor_version":"0.0.330",
            "span":{"path":"src/lib.rs","start":{"line":1,"column":2},"end":{"line":3,"column":4}}
        })
    );
}

#[test]
fn import_evidence_serializes_only_present_fields_and_round_trips() {
    let value = serde_json::to_value(evidence_with_import()).expect("serialize evidence");
    assert_eq!(
        value["import"],
        json!({"specifier":"@/lib/foo","binding_kind":"named","imported_name":"fooHelper"})
    );
    let parsed: AgentEvidence = serde_json::from_value(value).expect("round trip");
    assert_eq!(parsed, evidence_with_import());
    assert_eq!(
        parsed.import().map(|import| import.specifier().as_str()),
        Some("@/lib/foo")
    );

    let full = AgentImportEvidence::new(
        parse("crate::domain::Named"),
        Some(AgentImportBindingKind::Named),
        Some(parse("Named")),
        Some(parse("NameContract")),
        true,
    )
    .expect("full import evidence");
    assert_eq!(
        serde_json::to_value(&full).unwrap(),
        json!({
            "specifier":"crate::domain::Named",
            "binding_kind":"named",
            "imported_name":"Named",
            "local_name":"NameContract",
            "type_only":true
        })
    );
    let specifier_only: AgentImportEvidence =
        serde_json::from_value(json!({"specifier":"example.com/pkg/util"}))
            .expect("specifier only");
    assert_eq!(specifier_only.binding_kind(), None);
    assert_eq!(
        serde_json::to_value(&specifier_only).unwrap(),
        json!({"specifier":"example.com/pkg/util"})
    );
}

#[test]
fn import_binding_kind_is_a_closed_enum() {
    for kind in [
        "default",
        "named",
        "namespace",
        "import_equals",
        "side_effect",
        "require",
        "dynamic",
        "import_type",
        "named_reexport",
        "namespace_reexport",
        "export_star",
        "reexport",
        "glob",
        "glob_reexport",
        "extern_crate",
    ] {
        let parsed: AgentImportBindingKind =
            serde_json::from_value(json!(kind)).unwrap_or_else(|_| panic!("{kind} is valid"));
        assert_eq!(serde_json::to_value(parsed).unwrap(), json!(kind));
    }
    for invalid in ["Named", "wildcard", "", "named_import"] {
        assert!(
            serde_json::from_value::<AgentImportEvidence>(
                json!({"specifier":"./a","binding_kind":invalid})
            )
            .is_err(),
            "binding_kind {invalid:?} must be rejected"
        );
    }
}

#[test]
fn import_specifier_and_names_are_bounded_and_credential_free() {
    let at_limit = "a".repeat(MAX_AGENT_IMPORT_SPECIFIER_BYTES);
    assert!(AgentImportSpecifier::parse(&at_limit).is_ok());
    assert!(AgentImportSpecifier::parse("a".repeat(MAX_AGENT_IMPORT_SPECIFIER_BYTES + 1)).is_err());
    assert!(AgentImportSpecifier::parse("").is_err());
    assert!(AgentImportSpecifier::parse("./a\u{7}b").is_err());
    assert!(AgentImportSpecifier::parse("./a\nb").is_err());
    assert!(
        serde_json::from_value::<AgentImportEvidence>(
            json!({"specifier":"a".repeat(MAX_AGENT_IMPORT_SPECIFIER_BYTES + 1)})
        )
        .is_err()
    );

    for credential in [
        "https://cdn.example.test/mod.js?token=abc123",
        concat!("gh", "p_0123456789abcdef0123456789abcdef"),
        concat!("Bear", "er abcdefghijklmnop"),
    ] {
        assert_eq!(
            AgentImportEvidence::new(parse(credential), None, None, None, false),
            Err(ContractBuildError::ImportEvidence),
            "{credential}"
        );
        assert!(
            serde_json::from_value::<AgentImportEvidence>(json!({"specifier":credential})).is_err(),
            "{credential}"
        );
    }
    assert_eq!(
        AgentImportEvidence::new(
            parse("./auth"),
            Some(AgentImportBindingKind::Named),
            Some(parse("apiKey")),
            None,
            false
        ),
        Err(ContractBuildError::ImportEvidence)
    );
    assert!(
        serde_json::from_value::<AgentImportEvidence>(
            json!({"specifier":"./auth","local_name":"clientSecret"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<AgentImportEvidence>(
            json!({"specifier":"./a","imported_name":"x".repeat(257)})
        )
        .is_err()
    );
}

#[test]
fn import_specifier_with_url_userinfo_is_rejected_on_build_and_deserialize() {
    for specifier in [
        concat!("https://alice:s3cr3tvalue", "@registry.example.test/mod.js"),
        concat!("https://u:p", "@host/x.js"),
        "git+ssh://user@host/x",
    ] {
        assert_eq!(
            AgentImportEvidence::new(parse(specifier), None, None, None, false),
            Err(ContractBuildError::ImportEvidence),
            "{specifier}"
        );
        assert!(
            serde_json::from_value::<AgentImportEvidence>(json!({"specifier":specifier})).is_err(),
            "{specifier}"
        );
    }
    for specifier in [
        "@scope/pkg",
        concat!("npm:", "@scope/pkg@1.0.0"),
        "jsr:@std/path",
        "node:fs",
        concat!("https://esm.sh/", "@scope/pkg@1.0.0"),
        concat!("https://cdn.example.test/mod.js?v", "@1"),
        concat!("https://cdn.example.test/mod.js#v", "@1"),
    ] {
        assert!(
            AgentImportEvidence::new(parse(specifier), None, None, None, false).is_ok(),
            "{specifier}"
        );
        assert!(
            serde_json::from_value::<AgentImportEvidence>(json!({"specifier":specifier})).is_ok(),
            "{specifier}"
        );
    }
}

#[test]
fn import_evidence_rejects_raw_properties_and_detail() {
    for field in [
        "properties",
        "detail",
        "raw",
        "occurrence_kind",
        "module_specifier",
    ] {
        let mut value = serde_json::to_value(import_evidence()).expect("serialize import");
        value[field] = json!("raw");
        assert!(
            serde_json::from_value::<AgentImportEvidence>(value).is_err(),
            "AgentImportEvidence accepted {field}"
        );
    }
}

#[test]
fn issue_579_analysis_degradations_are_optional_bounded_and_round_trip() {
    use depgraph_agent_contract::{
        AgentAnalysisDegradation, AgentId, AgentLabel, AgentToken,
        MAX_AGENT_ANALYSIS_DEGRADATION_REASONS,
    };

    let page = || Page::new(vec![edge()], 1, true, None).expect("complete edge page");
    let plain = AgentDependenciesResponse::new(
        node(),
        AgentDependencyDirection::Outgoing,
        false,
        true,
        1,
        page(),
    )
    .unwrap();
    // Without degradation the bytes are those of the response before #579.
    let plain_value = serde_json::to_value(&plain).unwrap();
    assert!(plain_value.get("analysis_degradations").is_none());

    let degradation = AgentAnalysisDegradation::new(
        AgentId::parse("profile:rust").unwrap(),
        AgentToken::parse("rust").unwrap(),
        AgentToken::parse("syntax-only").unwrap(),
        vec![AgentLabel::parse("rust-hir-memory-budget").unwrap()],
    )
    .unwrap();
    let degraded = plain
        .clone()
        .with_analysis_degradations(vec![degradation.clone()]);
    let value = serde_json::to_value(&degraded).unwrap();
    assert_eq!(
        value["analysis_degradations"],
        json!([{
            "profile_id": "profile:rust",
            "language": "rust",
            "analysis_mode": "syntax-only",
            "reasons": ["rust-hir-memory-budget"]
        }])
    );
    let mut without = value.clone();
    without
        .as_object_mut()
        .unwrap()
        .remove("analysis_degradations");
    assert_eq!(without, plain_value);
    assert_eq!(
        serde_json::from_value::<AgentDependenciesResponse>(value.clone()).unwrap(),
        degraded
    );
    let output = serde_json::from_value::<AgentDependenciesOutput>(value).unwrap();
    assert_eq!(output.detail(), AgentDependencyDetail::Full);

    // Bounds and closed fields are enforced on input.
    let too_many_reasons =
        vec![AgentLabel::parse("reason").unwrap(); MAX_AGENT_ANALYSIS_DEGRADATION_REASONS + 1];
    assert!(
        AgentAnalysisDegradation::new(
            AgentId::parse("profile:rust").unwrap(),
            AgentToken::parse("rust").unwrap(),
            AgentToken::parse("syntax-only").unwrap(),
            too_many_reasons,
        )
        .is_err()
    );
    let mut unknown = serde_json::to_value(&degraded).unwrap();
    unknown["analysis_degradations"][0]["extra"] = json!(true);
    assert!(serde_json::from_value::<AgentDependenciesResponse>(unknown).is_err());

    // Core values outside the Agent contract are skipped, not failed.
    let projected = AgentAnalysisDegradation::project_core(&[
        depgraph_core::service::AnalysisDegradation {
            profile_id: "profile:rust".to_owned(),
            language: "rust".to_owned(),
            analysis_mode: "syntax-only".to_owned(),
            reasons: vec![
                "rust-hir-memory-budget".to_owned(),
                "bad\nreason".to_owned(),
            ],
        },
        depgraph_core::service::AnalysisDegradation {
            profile_id: "not an id".to_owned(),
            language: "rust".to_owned(),
            analysis_mode: "syntax-only".to_owned(),
            reasons: Vec::new(),
        },
    ]);
    assert_eq!(projected, vec![degradation]);
}

#[test]
fn issue_566_context_summary_replaces_profile_ids_and_full_keeps_the_legacy_bytes() {
    use depgraph_agent_contract::{AgentContextDetail, AgentContextOutput, AgentContextSummary};

    let legacy = context();
    let full = AgentContextOutput::project(legacy.clone(), AgentContextDetail::Full);
    assert_eq!(
        canonical_json_bytes(&full).unwrap(),
        canonical_json_bytes(&legacy).unwrap()
    );
    let full_value = serde_json::to_value(&full).unwrap();
    assert!(full_value.get("detail").is_none());
    assert_eq!(
        serde_json::from_value::<AgentContextOutput>(full_value.clone()).unwrap(),
        full
    );

    let summary = AgentContextOutput::project(legacy, AgentContextDetail::Summary);
    assert_eq!(summary.detail(), AgentContextDetail::Summary);
    let value = serde_json::to_value(&summary).unwrap();
    assert_eq!(value["detail"], "summary");
    let details = &value["snapshot"]["details"];
    assert!(details.get("profile_ids").is_none(), "{value}");
    let profile_count = full_value["snapshot"]["details"]["profile_ids"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(details["profile_count"], profile_count);
    let mut expected = full_value["snapshot"]["details"].clone();
    expected.as_object_mut().unwrap().remove("profile_ids");
    expected["profile_count"] = json!(profile_count);
    assert_eq!(details, &expected);
    assert_eq!(
        serde_json::from_value::<AgentContextOutput>(value.clone()).unwrap(),
        summary
    );
    assert_unknown_field_rejected::<AgentContextSummary>("AgentContextSummary", value.clone());
    let mut nested = value.clone();
    nested["snapshot"]["details"]["profile_ids"] = json!([]);
    assert!(serde_json::from_value::<AgentContextSummary>(nested).is_err());
    let mut unavailable = value.clone();
    unavailable["snapshot"] = json!({"available": true});
    assert!(serde_json::from_value::<AgentContextSummary>(unavailable).is_err());
    let mut empty = value;
    empty["enabled_capabilities"] = json!([]);
    assert!(serde_json::from_value::<AgentContextSummary>(empty).is_err());
    // An unknown detail never falls back to the legacy shape.
    let mut other = full_value;
    other["detail"] = json!("paths");
    assert!(serde_json::from_value::<AgentContextOutput>(other).is_err());
}

fn import_group(imports: Vec<AgentImportEvidence>, import_count: u64) -> Value {
    json!({
        "source_id": "file:a",
        "source_path": "src/a.ts",
        "target_id": "file:b",
        "edge_kinds": ["imports", "reexports"],
        "edge_count": 3,
        "imports": imports,
        "import_count": import_count
    })
}

#[test]
fn issue_566_import_groups_validate_kinds_and_counts() {
    use depgraph_agent_contract::{
        AgentEdgesImportsResponse, AgentImportGroup, MAX_AGENT_IMPORT_GROUP_NAMES,
    };

    let group: AgentImportGroup =
        serde_json::from_value(import_group(vec![import_evidence()], 1)).unwrap();
    assert_eq!(group.source_path().unwrap().as_str(), "src/a.ts");
    assert!(group.target_path().is_none());
    assert_eq!(group.import_count(), 1);
    assert_unknown_field_rejected::<AgentImportGroup>(
        "AgentImportGroup",
        import_group(vec![import_evidence()], 1),
    );
    // A count below the listed facts is rejected; a larger count marks a list
    // trimmed to the name bound or to the page byte budget.
    assert!(
        serde_json::from_value::<AgentImportGroup>(import_group(vec![import_evidence()], 0))
            .is_err()
    );
    assert!(
        serde_json::from_value::<AgentImportGroup>(import_group(vec![import_evidence()], 2))
            .is_ok()
    );
    let full = vec![import_evidence(); MAX_AGENT_IMPORT_GROUP_NAMES];
    assert!(serde_json::from_value::<AgentImportGroup>(import_group(full.clone(), 300)).is_ok());
    let mut too_many = full;
    too_many.push(import_evidence());
    assert!(serde_json::from_value::<AgentImportGroup>(import_group(too_many, 300)).is_err());
    for (field, value) in [
        ("edge_kinds", json!([])),
        ("edge_kinds", json!(["reexports", "imports"])),
        ("edge_kinds", json!(["imports", "imports"])),
        ("edge_count", json!(1)),
    ] {
        let mut invalid = import_group(vec![], 0);
        invalid[field] = value;
        assert!(
            serde_json::from_value::<AgentImportGroup>(invalid).is_err(),
            "{field}"
        );
    }

    let page = Page::new(vec![group.clone()], 1, true, None).unwrap();
    let response = AgentEdgesImportsResponse::new(page);
    let output = AgentEdgesOutput::Imports(response.clone());
    assert_eq!(output.detail(), AgentEdgeDetail::Imports);
    let value = serde_json::to_value(&output).unwrap();
    assert_eq!(value["detail"], "imports");
    assert_eq!(
        value["groups"]["items"][0],
        serde_json::to_value(&group).unwrap()
    );
    assert_eq!(
        serde_json::from_value::<AgentEdgesOutput>(value.clone()).unwrap(),
        output
    );
    assert_unknown_field_rejected::<AgentEdgesImportsResponse>("AgentEdgesImportsResponse", value);
    // An empty imports page keeps its tag, so it never reads as an empty full page.
    let empty = AgentEdgesOutput::Imports(AgentEdgesImportsResponse::new(
        Page::new(Vec::new(), 0, true, None).unwrap(),
    ));
    let empty_value = serde_json::to_value(&empty).unwrap();
    assert_eq!(
        serde_json::from_value::<AgentEdgesOutput>(empty_value).unwrap(),
        empty
    );
}

#[test]
fn issue_566_fan_in_items_require_a_dependent() {
    use depgraph_agent_contract::AgentFanInItem;

    let item = json!({
        "node_id": "file:a",
        "kind": "file",
        "path": "src/lib/a.ts",
        "fan_in": 2,
        "edge_count": 3
    });
    let parsed: AgentFanInItem = serde_json::from_value(item.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), item);
    for (prefix, matches) in [
        ("src/lib", true),
        ("src/lib/a.ts", true),
        ("src/li", false),
        ("src/lib/a", false),
    ] {
        assert_eq!(
            parsed.path_has_prefix(&parse::<RepositoryRelativePath>(prefix)),
            matches,
            "{prefix}"
        );
    }
    assert_unknown_field_rejected::<AgentFanInItem>("AgentFanInItem", item.clone());
    for (field, value) in [("fan_in", json!(0)), ("edge_count", json!(1))] {
        let mut invalid = item.clone();
        invalid[field] = value;
        assert!(
            serde_json::from_value::<AgentFanInItem>(invalid).is_err(),
            "{field}"
        );
    }
    let mut pathless = item;
    pathless.as_object_mut().unwrap().remove("path");
    let pathless: AgentFanInItem = serde_json::from_value(pathless).unwrap();
    assert!(!pathless.path_has_prefix(&parse::<RepositoryRelativePath>("src")));
}
