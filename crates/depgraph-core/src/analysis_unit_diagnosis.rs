//! Per-unit explanation of incomplete analysis and checkpoint reuse.
//!
//! The diagnosis only reports facts that an executed or replayed worker
//! stream contains, plus the planner's own static references. It never
//! estimates a worker result for a unit that did not produce one.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::worker::WorkerEvents;

/// Examples kept per category; counts are always complete.
const MAX_EXAMPLES_PER_CATEGORY: usize = 3;

const V2: &str = "depgraph-analysis-unit-v2";

/// Incompleteness reasons whose value is a pure function of the checkpoint
/// key's inputs: owned and context sources, configuration, the installed
/// declaration witness, and the worker/toolchain identity.  Every other
/// reason (definition-graph failure, framework or syntax gaps, a graph that
/// was not emitted) re-runs the unit.
const PARTIAL_REUSABLE_REASONS: [&str; 4] = [
    "typescript_definition_graph_incomplete",
    "typescript_emitted_semantic_diagnostics_present",
    "typescript_semantic_diagnostics_present",
    "unresolved_dependency_sites",
];

/// The diagnostic emission cap sorts and truncates the program's unique
/// diagnostics, so it is deterministic and does not prevent partial reuse.
const DETERMINISTIC_TRUNCATION_CODES: [&str; 1] =
    ["web.typescript_semantic_scaffold_diagnostics_truncated"];

/// Words that mark a bounded, budgeted, or I/O-dependent outcome.  A partial
/// result that mentions one is never reused.
const NON_DETERMINISTIC_MARKERS: [&str; 6] = [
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
    /// A Web semantic stage that stopped short of `semantic-complete` only for
    /// reasons derived from the checkpoint key's inputs.  Replay re-emits the
    /// same diagnostics and incomplete coverage, so nothing is upgraded.
    Partial,
    /// Re-run the unit next time.
    Rejected(String),
}

impl CheckpointReusability {
    pub(crate) fn reusable(&self) -> bool {
        !matches!(self, Self::Rejected(_))
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Rejected(_) => "rejected",
        }
    }
}

/// Decide whether an incomplete Web semantic stream can be kept as a partial
/// checkpoint.  `events` must contain at least the stream's
/// `profile_declared`, `profile_completed`, `scan_completed` and `diagnostic`
/// events.
pub(crate) fn partial_semantic_checkpoint(events: &[Value]) -> Result<(), String> {
    let declared = events
        .iter()
        .filter(|event| event["event"] == "profile_declared")
        .collect::<Vec<_>>();
    if declared.is_empty() {
        return Err("partial-requires-profile".into());
    }
    for event in &declared {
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
    let completions = events
        .iter()
        .filter(|event| matches!(event["event"].as_str(), Some("profile_completed" | "scan_completed")))
        .collect::<Vec<_>>();
    if !completions
        .iter()
        .any(|event| event["event"] == "profile_completed")
        || !completions.iter().any(|event| event["event"] == "scan_completed")
    {
        return Err("partial-requires-completion".into());
    }
    for event in &completions {
        let coverage = &event["coverage"];
        let levels = coverage["completeness"].as_array();
        if !levels.is_some_and(|levels| levels.iter().any(|level| level == "syntax-complete")) {
            return Err("semantic-incomplete:syntax-incomplete".into());
        }
        if coverage["project_code_executed"] != Value::Bool(false) {
            return Err("semantic-incomplete:project-code-execution-unproven".into());
        }
        let reasons = coverage["reasons"].as_array().cloned().unwrap_or_default();
        if reasons.is_empty() {
            return Err("semantic-incomplete:reason-missing".into());
        }
        for reason in &reasons {
            let reason = reason.as_str().unwrap_or("non-string-reason");
            if !PARTIAL_REUSABLE_REASONS.contains(&reason) {
                return Err(format!("semantic-incomplete:{reason}"));
            }
        }
    }
    for event in events.iter().filter(|event| event["event"] == "diagnostic") {
        let diagnostic = &event["diagnostic"];
        let code = diagnostic["code"].as_str().unwrap_or_default();
        if DETERMINISTIC_TRUNCATION_CODES.contains(&code) {
            continue;
        }
        let reason = diagnostic["properties"]["reason"].as_str().unwrap_or_default();
        for text in [code, reason] {
            let lower = text.to_ascii_lowercase();
            if NON_DETERMINISTIC_MARKERS
                .iter()
                .any(|marker| lower.contains(marker))
            {
                return Err(format!("semantic-incomplete:{text}"));
            }
        }
    }
    Ok(())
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
    /// `web.external_declaration_incomplete` records (the worker keeps at
    /// most 128 per stream).
    pub missing_external_declarations: u64,
    /// TypeScript diagnostics of the isolated program that report a missing
    /// module or type declaration, counted before the emission cap.
    pub missing_module_declarations: u64,
    /// All unique TypeScript diagnostics of the isolated program.
    pub typescript_diagnostics: u64,
    /// Completeness reasons of the unit's profile and scan completions.
    pub incomplete_reasons: Vec<String>,
    /// Whether the stream claimed `semantic-complete`.
    pub semantic_complete: bool,
}

/// Why a unit is incomplete and what happened to its checkpoint.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AnalysisUnitDiagnosis {
    /// Static plan references with an unknown resolution.
    #[serde(default)]
    pub unknown_dependencies: u64,
    /// `reused-complete`, `reused-partial`, `stored-complete`,
    /// `stored-partial`, or `not-stored:<reason>`.
    #[serde(default)]
    pub checkpoint: String,
    /// Absent when no worker stream was produced (for example, a failed or
    /// cancelled unit).  Nothing is estimated in its place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<AnalysisUnitWorkerFacts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<AnalysisUnitDiagnosisExample>,
}

impl AnalysisUnitDiagnosis {
    /// Record the planner's unknown references, keeping a bounded example set.
    pub fn set_unknown_references<'a>(
        &mut self,
        references: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
    ) {
        let mut count = 0_u64;
        let mut examples = BTreeSet::new();
        for (specifier, path) in references {
            count += 1;
            examples.insert(AnalysisUnitDiagnosisExample {
                category: "unknown_dependency".into(),
                specifier: Some(specifier.to_owned()),
                path: path.map(ToOwned::to_owned),
            });
        }
        self.unknown_dependencies = count;
        self.examples
            .retain(|example| example.category != "unknown_dependency");
        self.examples
            .extend(examples.into_iter().take(MAX_EXAMPLES_PER_CATEGORY));
        self.examples.sort();
    }
}

pub(crate) fn checkpoint_disposition(reused: bool, reusability: &CheckpointReusability) -> String {
    match (reused, reusability) {
        (_, CheckpointReusability::Rejected(reason)) => format!("not-stored:{reason}"),
        (true, other) => format!("reused-{}", other.label()),
        (false, other) => format!("stored-{}", other.label()),
    }
}

/// Read the diagnosis facts from a worker stream.  Returns `None` for an empty
/// stream so a failed unit is not shown as a clean one.
pub(crate) fn diagnose_worker_events(events: &WorkerEvents) -> Option<(AnalysisUnitWorkerFacts, Vec<AnalysisUnitDiagnosisExample>)> {
    if events.is_empty() {
        return None;
    }
    let mut facts = AnalysisUnitWorkerFacts::default();
    let mut reasons = BTreeSet::new();
    let mut summary_missing = None::<u64>;
    let mut summary_total = None::<u64>;
    let mut scaffold_missing = 0_u64;
    let mut completed = 0_usize;
    let mut semantic = 0_usize;
    let mut examples = ExampleSet::default();
    let mut declared_diagnostics = 0_u64;
    for event in events.select(|name| {
        matches!(
            name,
            "profile_declared" | "profile_completed" | "scan_completed" | "diagnostic"
        )
    }) {
        match event["event"].as_str() {
            Some("profile_declared") => {
                let value = event["profile"]["properties"]["typescript_semantic_diagnostics"]
                    .as_str()
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                declared_diagnostics = declared_diagnostics.max(value);
            }
            Some("profile_completed") => {
                completed += 1;
                let coverage = &event["coverage"];
                facts.unresolved_sites += coverage["unresolved"].as_u64().unwrap_or(0);
                if coverage["completeness"]
                    .as_array()
                    .is_some_and(|levels| levels.iter().any(|level| level == "semantic-complete"))
                {
                    semantic += 1;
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
            Some("scan_completed") => {
                reasons.extend(
                    event["coverage"]["reasons"]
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
                    Some("web.external_declaration_incomplete") => {
                        facts.missing_external_declarations += 1;
                        examples.add(
                            "missing_external_declaration",
                            properties["module_specifier"].as_str(),
                            properties["declaration_path"].as_str(),
                        );
                    }
                    Some("web.typescript_semantic_diagnostic_summary") => {
                        summary_missing = Some(
                            summary_missing
                                .unwrap_or(0)
                                .max(properties["missing_module_declarations"].as_u64().unwrap_or(0)),
                        );
                        summary_total = Some(
                            summary_total
                                .unwrap_or(0)
                                .max(properties["typescript_diagnostics"].as_u64().unwrap_or(0)),
                        );
                        for entry in properties["missing_modules"].as_array().into_iter().flatten() {
                            examples.add(
                                "missing_module_declaration",
                                entry["specifier"].as_str(),
                                entry["example_path"].as_str(),
                            );
                        }
                    }
                    Some("web.typescript_semantic_scaffold_diagnostic") => {
                        if let Some(specifier) = properties["module_specifier"].as_str() {
                            scaffold_missing += 1;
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
    if facts.unresolved_sites > 0 {
        for encoded in events.as_encoded() {
            if examples.full("unresolved_site") {
                break;
            }
            if encoded.name() != Some("dependency_site")
                || !encoded.as_json().contains("\"resolution_status\":\"unresolved\"")
            {
                continue;
            }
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
    }
    facts.missing_module_declarations = summary_missing.unwrap_or(scaffold_missing);
    facts.typescript_diagnostics = summary_total.unwrap_or(0).max(declared_diagnostics);
    facts.incomplete_reasons = reasons.into_iter().collect();
    facts.semantic_complete = completed > 0 && semantic == completed;
    Some((facts, examples.items.into_iter().collect()))
}

#[derive(Default)]
struct ExampleSet {
    items: BTreeSet<AnalysisUnitDiagnosisExample>,
    per_category: std::collections::BTreeMap<&'static str, usize>,
}

impl ExampleSet {
    fn full(&self, category: &str) -> bool {
        self.per_category.get(category).copied().unwrap_or(0) >= MAX_EXAMPLES_PER_CATEGORY
    }

    fn add(&mut self, category: &'static str, specifier: Option<&str>, path: Option<&str>) {
        if self.full(category) {
            return;
        }
        if self.items.insert(AnalysisUnitDiagnosisExample {
            category: category.into(),
            specifier: specifier.map(ToOwned::to_owned),
            path: path.map(ToOwned::to_owned),
        }) {
            *self.per_category.entry(category).or_default() += 1;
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
        let mut issue_limit = web_stream(&["typescript_definition_graph_incomplete"]);
        issue_limit.push(json!({"event":"diagnostic","diagnostic":{
            "code":"web.typescript_semantic_ast_limit_exceeded","properties":{}}}));
        assert!(partial_semantic_checkpoint(&issue_limit).is_err());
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
        assert!(partial_semantic_checkpoint(&web_stream(&["unresolved_dependency_sites"])[..3]).is_err());
    }

    #[test]
    fn diagnosis_counts_worker_facts_and_keeps_examples_bounded() {
        let mut events = WorkerEvents::default();
        for event in web_stream(&["typescript_semantic_diagnostics_present", "unresolved_dependency_sites"]) {
            events.push_value(&event);
        }
        for index in 0..5 {
            events.push_value(&json!({"event":"diagnostic","diagnostic":{
                "code":"web.external_declaration_incomplete",
                "properties":{"reason":"external_declaration_missing_or_ambiguous",
                    "declaration_path":format!("src/file{index}.ts"),"module_specifier":"@cloudflare/workers-types"}}}));
        }
        events.push_value(&json!({"event":"diagnostic","diagnostic":{
            "code":"web.typescript_semantic_diagnostic_summary","properties":{
                "typescript_diagnostics":831,"missing_module_declarations":155,
                "missing_modules":[{"specifier":"cloudflare:workers","count":4,"example_path":"src/index.ts"}]}}}));
        events.push_value(&json!({"event":"dependency_site","site":{"specifier":"cloudflare:worker",
            "resolution_status":"unresolved","evidence":[{"path":"src/typo.ts"}]}}));
        let Some((facts, examples)) = diagnose_worker_events(&events) else {
            panic!("a non-empty stream must produce worker facts");
        };
        assert_eq!(facts.unresolved_sites, 1);
        assert_eq!(facts.missing_external_declarations, 5);
        assert_eq!(facts.missing_module_declarations, 155);
        assert_eq!(facts.typescript_diagnostics, 831);
        assert!(!facts.semantic_complete);
        assert_eq!(
            facts.incomplete_reasons,
            ["typescript_semantic_diagnostics_present", "unresolved_dependency_sites"]
        );
        let count = |category: &str| examples.iter().filter(|example| example.category == category).count();
        assert_eq!(count("missing_external_declaration"), 3);
        assert_eq!(count("missing_module_declaration"), 2);
        assert_eq!(count("unresolved_site"), 1);
        assert!(examples.contains(&AnalysisUnitDiagnosisExample {
            category: "unresolved_site".into(),
            specifier: Some("cloudflare:worker".into()),
            path: Some("src/typo.ts".into()),
        }));
        assert!(diagnose_worker_events(&WorkerEvents::default()).is_none());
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
