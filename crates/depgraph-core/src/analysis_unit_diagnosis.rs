//! Per-unit explanation of incomplete analysis and checkpoint reuse.
//!
//! The diagnosis only reports facts that an executed or replayed worker
//! stream contains, plus the planner's own static references. It never
//! estimates a worker result for a unit that did not produce one.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    analysis_plan::{AnalysisDependencyResolution, AnalysisUnit},
    worker::WorkerEvents,
};

/// Examples kept per category; counts are always complete.
const MAX_EXAMPLES_PER_CATEGORY: usize = 3;

/// Whether a worker stream may be written to, or read from, a unit checkpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CheckpointReusability {
    /// The stage reached its completeness claim.
    Complete,
    /// Re-run the unit next time.
    Rejected(String),
}

impl CheckpointReusability {
    pub(crate) fn reusable(&self) -> bool {
        !matches!(self, Self::Rejected(_))
    }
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
    /// `reused-complete`, `stored-complete`, or `not-stored:<reason>`.
    #[serde(default)]
    pub checkpoint: String,
    /// Absent when the worker stream did not complete (for example, a failed
    /// or cancelled unit).  Nothing is estimated in its place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<AnalysisUnitWorkerFacts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<AnalysisUnitDiagnosisExample>,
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
        (false, CheckpointReusability::Complete) => "stored-complete".into(),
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
                "analysis_unit_contract":"depgraph-analysis-unit-v2",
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
            checkpoint_disposition(false, &CheckpointReusability::Complete),
            "stored-complete"
        );
        assert_eq!(
            checkpoint_disposition(false, &CheckpointReusability::Rejected("x".into())),
            "not-stored:x"
        );
    }
}
