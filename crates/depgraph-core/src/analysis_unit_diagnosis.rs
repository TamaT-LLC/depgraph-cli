//! Per-unit explanation of incomplete analysis and checkpoint reuse.
//!
//! The diagnosis only reports facts that an executed or replayed worker
//! stream contains, plus the planner's own static references. It never
//! estimates a worker result for a unit that did not produce one.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    analysis_canonical::parse_framework_ledger,
    analysis_plan::{AnalysisDependencyResolution, AnalysisUnit},
    worker::WorkerEvents,
    worker_web_semantic::WEB_FRAMEWORK_COMPLETENESS_LEDGER_PROPERTY,
};

/// Examples kept per category; counts are always complete.
const MAX_EXAMPLES_PER_CATEGORY: usize = 3;

const V2: &str = "depgraph-analysis-unit-v2";

/// Incompleteness reasons whose value is a pure function of the checkpoint
/// key's inputs: owned and context sources, configuration, the installed
/// declaration witness, and the worker/toolchain identity.  A framework gap
/// counts only with the reasons of its ledger, see
/// [`framework_gaps_are_deterministic`], and a syntax gap only with the
/// reasons of the skipped files, see [`syntax_gaps_are_deterministic`].
/// Every other reason (definition-graph failure, a TypeScript graph that was
/// not emitted) re-runs the unit.
const PARTIAL_REUSABLE_REASONS: [&str; 7] = [
    "skipped_sites",
    "typescript_definition_graph_incomplete",
    "typescript_emitted_semantic_diagnostics_present",
    "typescript_semantic_diagnostics_present",
    "unresolved_dependency_sites",
    "unsupported_file_kind",
    "unsupported_syntax",
];

/// A framework in the unit has constructs that the static analysis cannot
/// follow. The worker lists why in its framework ledger.
const FRAMEWORK_GAP_REASON: &str = "framework_semantic_incomplete";

/// The ledger reason of every framework batch of a split package. It follows
/// from the split plan alone, so running the batch again cannot remove it.
const SPLIT_FRAMEWORK_RELATIONS: &str = "relations_between_source_batches_not_emitted";

/// The diagnostic emission cap sorts and truncates the program's unique
/// diagnostics, so it is deterministic and does not prevent partial reuse.
const DETERMINISTIC_TRUNCATION_CODE: &str =
    "web.typescript_semantic_scaffold_diagnostics_truncated";

/// The same for a Go typed or semantic stage: gaps the worker finds in packages
/// it loaded completely. A module it could not load, or a file it skipped, may
/// have failed for a reason the key doesn't hold.
const GO_PARTIAL_REUSABLE_REASONS: [&str; 3] = [
    "go-semantic-incomplete",
    "go-typed-incomplete",
    "unresolved-sites",
];

/// The diagnostics a Go stream with a partial checkpoint may hold. Each names a
/// construct in the loaded sources, or a version that is part of the key.
const GO_SOURCE_DIAGNOSTICS: [&str; 7] = [
    "go_call_unresolved",
    "go_callgraph_limit",
    "go_generate_not_executed",
    "go_module_version_best_effort",
    "go_semantic_owner",
    "go_ssa_candidate_incomplete",
    "go_value_reference_unresolved",
];

/// Words that mark a bounded, budgeted, failed or I/O-dependent outcome, such
/// as `web.file_read_failed`.  A partial result that mentions one is never
/// reused.
const NON_DETERMINISTIC_MARKERS: [&str; 8] = [
    "discarded",
    "failed",
    "limit",
    "exceeded",
    "truncated",
    "timeout",
    "budget",
    "unreadable",
];

/// Whether a worker stream may be written to, or read from, a unit checkpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CheckpointReusability {
    /// The stage reached its completeness claim.
    Complete,
    /// A Web semantic stage, or a Go typed or semantic one, that stopped short
    /// of its claim only for reasons derived from the checkpoint key's inputs.
    /// Replay re-emits the same diagnostics and incomplete coverage, so
    /// nothing is upgraded.
    Partial,
    /// Re-run the unit next time.
    Rejected(String),
}

impl CheckpointReusability {
    pub(crate) fn reusable(&self) -> bool {
        !matches!(self, Self::Rejected(_))
    }
}

/// Decide whether an incomplete Web semantic stream can be kept as a partial
/// checkpoint.  `events` must contain at least the stream's
/// `profile_declared`, `file_completed`, `profile_completed`,
/// `scan_completed` and `diagnostic` events.
pub(crate) fn partial_semantic_checkpoint(events: &[Value]) -> Result<(), String> {
    let named = |name: &'static str| events.iter().filter(move |event| event["event"] == name);
    let mut declared = named("profile_declared").peekable();
    if declared.peek().is_none() {
        return Err("partial-requires-profile".into());
    }
    for event in declared {
        let profile = &event["profile"];
        let properties = &profile["properties"];
        if profile["language"] != "web" || properties["analysis_unit_contract"] != V2 {
            return Err("partial-requires-web-analysis-unit".into());
        }
        for (key, expected) in [
            ("typescript_project_model_status", "ready"),
            ("typescript_definition_graph_status", "ready"),
            (
                "typescript_typechecker_status",
                "definition-import-type-call-graph-emitted",
            ),
        ] {
            if properties[key] != expected {
                return Err(format!("partial-requires-{key}-{expected}"));
            }
        }
    }
    if named("profile_completed").next().is_none() || named("scan_completed").next().is_none() {
        return Err("partial-requires-completion".into());
    }
    for event in named("profile_completed").chain(named("scan_completed")) {
        let coverage = &event["coverage"];
        let levels = coverage["completeness"].as_array();
        if !levels.is_some_and(|levels| levels.iter().any(|level| level == "syntax-complete"))
            && !syntax_gaps_are_deterministic(coverage, named("file_completed"))
        {
            return Err("semantic-incomplete:syntax-incomplete".into());
        }
        if coverage["project_code_executed"] != Value::Bool(false) {
            return Err("semantic-incomplete:project-code-execution-unproven".into());
        }
        let reasons = coverage["reasons"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if reasons.is_empty() {
            return Err("semantic-incomplete:reason-missing".into());
        }
        for reason in reasons {
            let reason = reason.as_str().unwrap_or("non-string-reason");
            let is_reusable = if reason == FRAMEWORK_GAP_REASON {
                named("profile_declared").all(framework_gaps_are_deterministic)
            } else {
                PARTIAL_REUSABLE_REASONS.contains(&reason)
            };
            if !is_reusable {
                return Err(format!("semantic-incomplete:{reason}"));
            }
        }
    }
    for diagnostic in named("diagnostic").map(|event| &event["diagnostic"]) {
        let code = diagnostic["code"].as_str().unwrap_or_default();
        if code == DETERMINISTIC_TRUNCATION_CODE {
            continue;
        }
        let reason = diagnostic["properties"]["reason"]
            .as_str()
            .unwrap_or_default();
        for text in [code, reason] {
            if mentions_non_deterministic_outcome(text) {
                return Err(format!("semantic-incomplete:{text}"));
            }
        }
    }
    Ok(())
}

/// Whether an incomplete Go typed or semantic stream can be kept as a partial
/// checkpoint. `events` must contain at least the same events as for
/// [`partial_semantic_checkpoint`].
pub(crate) fn is_partial_go_checkpoint(events: &[Value]) -> bool {
    let named = |name: &'static str| events.iter().filter(move |event| event["event"] == name);
    let is_loaded = |event: &Value| {
        let profile = &event["profile"];
        let properties = &profile["properties"];
        profile["language"] == "go"
            && properties["analysis_unit_contract"] == V2
            && properties["go_packages_status"] == "loaded"
    };
    let is_complete_but_for_the_sources = |event: &Value| {
        let coverage = &event["coverage"];
        let reasons = coverage["reasons"].as_array();
        coverage["project_code_executed"] == false
            && (coverage["completeness"].as_array())
                .is_some_and(|levels| levels.iter().any(|level| level == "syntax-complete"))
            && reasons.is_some_and(|reasons| {
                !reasons.is_empty()
                    && (reasons.iter()).all(|reason| {
                        GO_PARTIAL_REUSABLE_REASONS
                            .iter()
                            .any(|known| reason == known)
                    })
            })
    };
    let has_only = |name: &'static str, is_expected: &dyn Fn(&Value) -> bool| {
        let mut found = named(name).peekable();
        found.peek().is_some() && found.all(is_expected)
    };
    has_only("profile_declared", &is_loaded)
        && has_only("profile_completed", &is_complete_but_for_the_sources)
        && has_only("scan_completed", &is_complete_but_for_the_sources)
        && named("diagnostic").all(|event| {
            let code = &event["diagnostic"]["code"];
            GO_SOURCE_DIAGNOSTICS.iter().any(|known| code == known)
        })
}

fn mentions_non_deterministic_outcome(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    NON_DETERMINISTIC_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Whether every gap in the syntax follows from the sources: a file of a kind
/// that the worker does not parse, or a construct that the parser rejects.
/// Every other gap, such as a file or metadata that could not be read, skips a
/// file for another reason.
fn syntax_gaps_are_deterministic<'a>(
    coverage: &Value,
    files: impl Iterator<Item = &'a Value>,
) -> bool {
    let mut skipped = files.filter(|file| file["skipped"] != false).peekable();
    (skipped.peek().is_some() || coverage["unsupported_syntax"].as_u64() > Some(0))
        && skipped.all(|file| file["reason"] == "unsupported_file_kind")
}

/// The reasons in a framework ledger that name no site or diagnostic, and
/// follow from the sources or the split plan alone.
const REUSABLE_LEDGER_REASONS: [&str; 4] = [
    "framework_semantic_graph_not_emitted",
    SPLIT_FRAMEWORK_RELATIONS,
    "typescript_definition_graph_unavailable",
    "typescript_semantic_prerequisite_incomplete",
];

/// Whether every reason in the framework ledger of a declared profile follows
/// from the sources. A ledger that is missing or unreadable proves nothing.
fn framework_gaps_are_deterministic(declared: &Value) -> bool {
    let ledger = &declared["profile"]["properties"][WEB_FRAMEWORK_COMPLETENESS_LEDGER_PROPERTY];
    parse_framework_ledger(ledger).is_ok_and(|entries| {
        let mut reasons = entries.values().flat_map(|entry| &entry.reasons).peekable();
        reasons.peek().is_some()
            && reasons.all(|reason| {
                let is_known = REUSABLE_LEDGER_REASONS.contains(&reason.as_str())
                    || ["unresolved:", "diagnostic:"]
                        .iter()
                        .any(|family| reason.starts_with(family));
                is_known && !mentions_non_deterministic_outcome(reason)
            })
    })
}

/// One representative reference behind a count.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AnalysisUnitDiagnosisExample {
    /// `unknown_dependency`, `unresolved_site`, `missing_external_declaration`
    /// or `missing_module_declaration`.
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub specifier: Option<String>,
    /// The referencing file, when the evidence names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Facts read from the unit's worker stream (executed or replayed).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AnalysisUnitWorkerFacts {
    /// Dependency sites the worker reported as unresolved.
    pub unresolved_sites: u64,
    /// `web.external_declaration_incomplete` records that name a module a
    /// declaration file references but no declaration could be resolved for:
    /// one per declaration file and reason (each of the worker's two issue
    /// lists keeps at most 128).
    pub missing_external_declarations: u64,
    /// Emitted TypeScript diagnostics of the isolated program that report a
    /// missing module or type declaration (at most 256 diagnostics are
    /// emitted per program).
    pub missing_module_declarations: u64,
    /// All unique TypeScript diagnostics of the isolated program.
    pub typescript_diagnostics: u64,
    /// Completeness reasons of the unit's profile and scan completions.
    pub incomplete_reasons: Vec<String>,
    /// Whether the semantic stage reached `semantic-complete`.
    pub semantic_complete: bool,
}

/// Why a unit is incomplete and what happened to its checkpoint.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AnalysisUnitDiagnosis {
    /// Static plan references with an unknown resolution.
    #[serde(default)]
    pub unknown_dependencies: u64,
    /// `reused-complete`, `reused-partial`, `stored-complete`,
    /// `stored-partial`, or `not-stored:<reason>`. With
    /// `DEPGRAPH_VERIFY_CHECKPOINTS=1`, a unit whose checkpoint would have
    /// been reused runs anyway and reports `verified-equal` or
    /// `verified-differs`.
    #[serde(default)]
    pub checkpoint: String,
    /// Absent when the worker stream did not complete (for example, a failed
    /// or cancelled unit).  Nothing is estimated in its place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<AnalysisUnitWorkerFacts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<AnalysisUnitDiagnosisExample>,
    /// Why a unit with a checkpoint key ran instead of replaying, compared
    /// with the unit's last committed checkpoint: the input kinds and key
    /// fields that differ.  Empty when the unit replayed or has no key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rerun_reasons: Vec<String>,
}

impl AnalysisUnitDiagnosis {
    /// Record the plan unit's unknown static references.  They come from
    /// discovery, so they are known even for a unit that produced no stream.
    pub fn set_plan_unknown_references(&mut self, unit: &AnalysisUnit) {
        self.set_unknown_references(
            unit.dependency_references
                .iter()
                .filter(|reference| reference.resolution == AnalysisDependencyResolution::Unknown)
                .map(|reference| {
                    (
                        reference.specifier.as_str(),
                        reference.evidence_path.as_deref(),
                    )
                }),
        );
    }

    /// Record unknown references, keeping a bounded example set.
    fn set_unknown_references<'a>(
        &mut self,
        references: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
    ) {
        let mut count = 0_u64;
        let mut examples = ExampleSet::default();
        for (specifier, path) in references {
            count += 1;
            examples.add("unknown_dependency", Some(specifier), path);
        }
        self.unknown_dependencies = count;
        self.examples.extend(examples.0);
        self.examples.sort();
    }
}

pub(crate) fn checkpoint_disposition(reused: bool, reusability: &CheckpointReusability) -> String {
    match (reused, reusability) {
        (_, CheckpointReusability::Rejected(reason)) => format!("not-stored:{reason}"),
        (true, CheckpointReusability::Complete) => "reused-complete".into(),
        (true, CheckpointReusability::Partial) => "reused-partial".into(),
        (false, CheckpointReusability::Complete) => "stored-complete".into(),
        (false, CheckpointReusability::Partial) => "stored-partial".into(),
    }
}

/// Read the diagnosis facts from a worker stream.  `selected` holds the
/// stream's profile, completion and diagnostic events, already parsed for the
/// checkpoint decision.  A stream without `scan_completed` (empty, or cut off
/// by a failure) has no worker facts, so a failed unit is not shown as a
/// clean one.  The caller sets the checkpoint.
pub(crate) fn diagnose_worker_events(
    selected: &[Value],
    events: &WorkerEvents,
    semantic_complete: bool,
) -> AnalysisUnitDiagnosis {
    if !selected
        .iter()
        .any(|event| event["event"] == "scan_completed")
    {
        return AnalysisUnitDiagnosis::default();
    }
    let mut facts = AnalysisUnitWorkerFacts {
        semantic_complete,
        ..AnalysisUnitWorkerFacts::default()
    };
    let mut reasons = BTreeSet::new();
    let mut examples = ExampleSet::default();
    for event in selected {
        let coverage = &event["coverage"];
        match event["event"].as_str() {
            Some("profile_declared") => {
                let value = event["profile"]["properties"]["typescript_semantic_diagnostics"]
                    .as_str()
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                facts.typescript_diagnostics = facts.typescript_diagnostics.max(value);
            }
            Some(name @ ("profile_completed" | "scan_completed")) => {
                if name == "profile_completed" {
                    facts.unresolved_sites += coverage["unresolved"].as_u64().unwrap_or(0);
                }
                reasons.extend(
                    coverage["reasons"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned),
                );
            }
            Some("diagnostic") => {
                let diagnostic = &event["diagnostic"];
                let properties = &diagnostic["properties"];
                match diagnostic["code"].as_str() {
                    // Limit, unreadable-file and truncation records name no
                    // module, so they are not missing declarations.
                    Some("web.external_declaration_incomplete") => {
                        if let Some(specifier) = properties["module_specifier"].as_str() {
                            facts.missing_external_declarations += 1;
                            examples.add(
                                "missing_external_declaration",
                                Some(specifier),
                                properties["declaration_path"].as_str(),
                            );
                        }
                    }
                    Some("web.typescript_semantic_scaffold_diagnostic") => {
                        if let Some(specifier) = properties["module_specifier"].as_str() {
                            facts.missing_module_declarations += 1;
                            examples.add(
                                "missing_module_declaration",
                                Some(specifier),
                                diagnostic["path"].as_str(),
                            );
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    // Stop once every unresolved site was seen or the examples are full.
    let mut unresolved = 0;
    for encoded in events.as_encoded() {
        if unresolved >= facts.unresolved_sites || examples.full("unresolved_site") {
            break;
        }
        if encoded.name() != Some("dependency_site")
            || !encoded
                .as_json()
                .contains("\"resolution_status\":\"unresolved\"")
        {
            continue;
        }
        unresolved += 1;
        let Ok(event) = encoded.value() else {
            continue;
        };
        let site = &event["site"];
        examples.add(
            "unresolved_site",
            site["specifier"].as_str(),
            site["evidence"][0]["path"].as_str(),
        );
    }
    facts.incomplete_reasons = reasons.into_iter().collect();
    AnalysisUnitDiagnosis {
        worker: Some(facts),
        examples: examples.0.into_iter().collect(),
        ..AnalysisUnitDiagnosis::default()
    }
}

/// Distinct examples, at most [`MAX_EXAMPLES_PER_CATEGORY`] per category.
#[derive(Default)]
struct ExampleSet(BTreeSet<AnalysisUnitDiagnosisExample>);

impl ExampleSet {
    fn full(&self, category: &str) -> bool {
        self.0
            .iter()
            .filter(|example| example.category == category)
            .count()
            >= MAX_EXAMPLES_PER_CATEGORY
    }

    fn add(&mut self, category: &str, specifier: Option<&str>, path: Option<&str>) {
        if !self.full(category) {
            self.0.insert(AnalysisUnitDiagnosisExample {
                category: category.into(),
                specifier: specifier.map(ToOwned::to_owned),
                path: path.map(ToOwned::to_owned),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn web_stream(reasons: &[&str]) -> Vec<Value> {
        vec![
            json!({"event":"profile_declared","profile":{"id":"p","language":"web","properties":{
                "analysis_unit_contract":V2,
                "typescript_project_model_status":"ready",
                "typescript_definition_graph_status":"ready",
                "typescript_typechecker_status":"definition-import-type-call-graph-emitted",
                "typescript_semantic_diagnostics":"4"}}}),
            json!({"event":"diagnostic","diagnostic":{"code":"web.typescript_semantic_scaffold_diagnostic","path":"src/index.ts",
                "properties":{"typescript_code":2307,"module_specifier":"cloudflare:workers"}}}),
            json!({"event":"profile_completed","profile_id":"p","coverage":{"completeness":["syntax-complete"],
                "project_code_executed":false,"unresolved":1,"reasons":reasons}}),
            json!({"event":"scan_completed","coverage":{"completeness":["syntax-complete"],
                "project_code_executed":false,"reasons":reasons}}),
        ]
    }

    #[test]
    fn deterministic_web_reasons_allow_a_partial_checkpoint() {
        let events = web_stream(&[
            "typescript_definition_graph_incomplete",
            "typescript_semantic_diagnostics_present",
            "unresolved_dependency_sites",
        ]);
        assert_eq!(partial_semantic_checkpoint(&events), Ok(()));
        let mut capped = events.clone();
        capped.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.typescript_semantic_scaffold_diagnostics_truncated","properties":{}}}));
        assert_eq!(partial_semantic_checkpoint(&capped), Ok(()));
    }

    #[test]
    fn framework_gaps_are_reusable_only_with_reasons_from_the_sources() {
        let with_ledger = |ledger: Value| {
            let mut events = web_stream(&["framework_semantic_incomplete"]);
            events[0]["profile"]["properties"]["web_framework_completeness_ledger"] = ledger;
            partial_semantic_checkpoint(&events)
        };
        let entry = |reasons: &[&str]| {
            json!(
                json!([{
                    "framework": "next",
                    "required_capabilities": ["routes"],
                    "emitted_capabilities": [],
                    "status": "incomplete",
                    "reasons": reasons,
                }])
                .to_string()
            )
        };
        assert_eq!(
            with_ledger(entry(&[
                "framework_semantic_graph_not_emitted",
                SPLIT_FRAMEWORK_RELATIONS,
                "typescript_semantic_prerequisite_incomplete",
                "unresolved:framework_target_unresolved",
            ])),
            Ok(())
        );
        let rejected = Err("semantic-incomplete:framework_semantic_incomplete".to_owned());
        for ledger in [
            json!(null),
            json!("[]"),
            json!("not JSON"),
            entry(&[]),
            entry(&["collector_delta_discarded"]),
            entry(&["collector_delta_discarded", SPLIT_FRAMEWORK_RELATIONS]),
            entry(&["collector_aborted"]),
            entry(&["unresolved:source_read_failed"]),
            entry(&["diagnostic:web.typescript_semantic_ast_limit_exceeded"]),
        ] {
            assert_eq!(with_ledger(ledger.clone()), rejected, "{ledger}");
        }
    }

    #[test]
    fn syntax_gaps_are_reusable_only_when_they_follow_from_the_sources() {
        let with_gaps =
            |unsupported_syntax: u64, skip_reasons: &[&str]| {
                let mut events = web_stream(&["skipped_sites", "unsupported_file_kind"]);
                for event in &mut events[2..] {
                    event["coverage"]["completeness"] = json!([]);
                    event["coverage"]["unsupported_syntax"] = json!(unsupported_syntax);
                }
                events.push(json!({"event":"file_completed","skipped":false,"reason":null}));
                events.extend(skip_reasons.iter().map(
                    |reason| json!({"event":"file_completed","skipped":true,"reason":reason}),
                ));
                partial_semantic_checkpoint(&events)
            };
        let kind = "unsupported_file_kind";
        assert_eq!(with_gaps(0, &[kind, kind]), Ok(()));
        assert_eq!(with_gaps(2, &[]), Ok(()));
        assert_eq!(with_gaps(2, &[kind]), Ok(()));
        let rejected = Err("semantic-incomplete:syntax-incomplete".to_owned());
        assert_eq!(with_gaps(0, &[]), rejected);
        assert_eq!(with_gaps(1, &["file_or_site_skipped"]), rejected);
        assert_eq!(with_gaps(1, &[kind, "file_or_site_skipped"]), rejected);
    }

    #[test]
    fn failures_limits_and_other_adapters_are_never_partial() {
        let failure = web_stream(&["typescript_definition_graph_failure"]);
        assert_eq!(
            partial_semantic_checkpoint(&failure),
            Err("semantic-incomplete:typescript_definition_graph_failure".into())
        );
        let mut limited = web_stream(&["typescript_definition_graph_incomplete"]);
        limited.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.external_declaration_incomplete",
            "properties":{"reason":"external_declaration_file_limit"}}}));
        assert_eq!(
            partial_semantic_checkpoint(&limited),
            Err("semantic-incomplete:external_declaration_file_limit".into())
        );
        let mut dropped_issues = web_stream(&["typescript_definition_graph_incomplete"]);
        dropped_issues.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.external_declaration_incomplete",
            "properties":{"reason":"external_declaration_issues_truncated"}}}));
        assert_eq!(
            partial_semantic_checkpoint(&dropped_issues),
            Err("semantic-incomplete:external_declaration_issues_truncated".into())
        );
        let mut issue_limit = web_stream(&["typescript_definition_graph_incomplete"]);
        issue_limit.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.typescript_semantic_ast_limit_exceeded","properties":{}}}));
        assert!(partial_semantic_checkpoint(&issue_limit).is_err());
        let mut read_failure = web_stream(&["unresolved_dependency_sites"]);
        read_failure.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.file_read_failed","properties":{}}}));
        assert_eq!(
            partial_semantic_checkpoint(&read_failure),
            Err("semantic-incomplete:web.file_read_failed".into())
        );
        let mut not_emitted = web_stream(&["unresolved_dependency_sites"]);
        not_emitted[0]["profile"]["properties"]["typescript_typechecker_status"] =
            json!("definition-import-type-call-graph-discarded");
        assert!(partial_semantic_checkpoint(&not_emitted).is_err());
        let mut go = web_stream(&["unresolved_dependency_sites"]);
        go[0]["profile"]["language"] = json!("go");
        assert_eq!(
            partial_semantic_checkpoint(&go),
            Err("partial-requires-web-analysis-unit".into())
        );
        let mut executed = web_stream(&["unresolved_dependency_sites"]);
        executed[2]["coverage"]["project_code_executed"] = json!(true);
        assert!(partial_semantic_checkpoint(&executed).is_err());
        let no_reason = web_stream(&[]);
        assert!(partial_semantic_checkpoint(&no_reason).is_err());
        assert!(
            partial_semantic_checkpoint(&web_stream(&["unresolved_dependency_sites"])[..3])
                .is_err()
        );
    }

    #[test]
    fn a_go_stream_is_partial_only_for_gaps_in_its_loaded_sources() {
        let stream = |reasons: &[&str], code: &str| {
            let coverage = json!({"completeness":["syntax-complete"],"project_code_executed":false,"reasons":reasons});
            vec![
                json!({"event":"profile_declared","profile":{"id":"p","language":"go","properties":{
                    "analysis_unit_contract":V2,"go_packages_status":"loaded"}}}),
                json!({"event":"diagnostic","diagnostic":{"code":code}}),
                json!({"event":"profile_completed","profile_id":"p","coverage":coverage}),
                json!({"event":"scan_completed","coverage":coverage}),
            ]
        };
        let gaps = ["go-semantic-incomplete", "unresolved-sites"];
        let events = stream(&gaps, "go_call_unresolved");
        assert!(is_partial_go_checkpoint(&events));
        let changed = |index: usize, path: &str, value: Value| {
            let mut events = events.clone();
            *events[index].pointer_mut(path).unwrap() = value;
            events
        };
        for (name, events) in [
            ("no reason", stream(&[], "go_call_unresolved")),
            (
                "a module left out",
                stream(
                    &["go-packages-parser-fallback", gaps[0]],
                    "go_call_unresolved",
                ),
            ),
            (
                "a file left out",
                stream(&["files-skipped"], "go_call_unresolved"),
            ),
            (
                "an unknown diagnostic",
                stream(&gaps, "go_packages_package_error"),
            ),
            (
                "a load that failed",
                changed(
                    0,
                    "/profile/properties/go_packages_status",
                    json!("partial"),
                ),
            ),
            (
                "another contract",
                changed(0, "/profile/properties/analysis_unit_contract", json!("v1")),
            ),
            (
                "another language",
                changed(0, "/profile/language", json!("web")),
            ),
            (
                "incomplete syntax",
                changed(2, "/coverage/completeness", json!([])),
            ),
            (
                "project code",
                changed(3, "/coverage/project_code_executed", json!(true)),
            ),
            ("no completion", events[..3].to_vec()),
            ("no profile", events[1..].to_vec()),
        ] {
            assert!(!is_partial_go_checkpoint(&events), "{name}");
        }
    }

    #[test]
    fn diagnosis_counts_worker_facts_and_keeps_examples_bounded() {
        let mut stream = web_stream(&[
            "typescript_semantic_diagnostics_present",
            "unresolved_dependency_sites",
        ]);
        for index in 0..5 {
            stream.push(json!({"event":"diagnostic","diagnostic":{
                "code":"web.external_declaration_incomplete",
                "properties":{"reason":"external_declaration_missing_or_ambiguous",
                    "declaration_path":format!("src/file{index}.ts"),"module_specifier":"@cloudflare/workers-types"}}}));
        }
        stream.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.external_declaration_incomplete",
            "properties":{"reason":"external_declaration_issues_truncated","declaration_path":"."}}}));
        stream.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.typescript_semantic_scaffold_diagnostic","path":"src/other.ts",
            "properties":{"module_specifier":"@acme/missing"}}}));
        stream.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.typescript_semantic_scaffold_diagnostic","path":"src/other.ts",
            "properties":{}}}));
        stream.push(
            json!({"event":"dependency_site","site":{"specifier":"cloudflare:worker",
            "resolution_status":"unresolved","evidence":[{"path":"src/typo.ts"}]}}),
        );
        let mut events = WorkerEvents::default();
        for event in &stream {
            events.push_value(event);
        }
        let diagnosis = diagnose_worker_events(&stream, &events, false);
        let (Some(facts), examples) = (diagnosis.worker, diagnosis.examples) else {
            panic!("a non-empty stream must produce worker facts");
        };
        assert_eq!(facts.unresolved_sites, 1);
        assert_eq!(facts.missing_external_declarations, 5);
        assert_eq!(facts.missing_module_declarations, 2);
        assert_eq!(facts.typescript_diagnostics, 4);
        assert!(!facts.semantic_complete);
        assert_eq!(
            facts.incomplete_reasons,
            [
                "typescript_semantic_diagnostics_present",
                "unresolved_dependency_sites"
            ]
        );
        let count = |category: &str| {
            examples
                .iter()
                .filter(|example| example.category == category)
                .count()
        };
        assert_eq!(count("missing_external_declaration"), 3);
        assert_eq!(count("missing_module_declaration"), 2);
        assert_eq!(count("unresolved_site"), 1);
        assert!(examples.contains(&AnalysisUnitDiagnosisExample {
            category: "unresolved_site".into(),
            specifier: Some("cloudflare:worker".into()),
            path: Some("src/typo.ts".into()),
        }));
        // A worker that failed mid-stream is not shown as a clean one.
        let cut_off = stream
            .into_iter()
            .filter(|event| event["event"] != "scan_completed")
            .collect::<Vec<_>>();
        assert_eq!(
            diagnose_worker_events(&cut_off, &events, false),
            AnalysisUnitDiagnosis::default()
        );
    }

    #[test]
    fn unknown_references_are_counted_with_bounded_examples() {
        let mut diagnosis = AnalysisUnitDiagnosis::default();
        diagnosis.set_unknown_references([
            ("a", Some("src/a.ts")),
            ("b", Some("src/b.ts")),
            ("c", None),
            ("d", Some("src/d.ts")),
        ]);
        assert_eq!(diagnosis.unknown_dependencies, 4);
        assert_eq!(diagnosis.examples.len(), 3);
        assert_eq!(
            checkpoint_disposition(true, &CheckpointReusability::Partial),
            "reused-partial"
        );
        assert_eq!(
            checkpoint_disposition(false, &CheckpointReusability::Complete),
            "stored-complete"
        );
        assert_eq!(
            checkpoint_disposition(false, &CheckpointReusability::Rejected("x".into())),
            "not-stored:x"
        );
    }
}
