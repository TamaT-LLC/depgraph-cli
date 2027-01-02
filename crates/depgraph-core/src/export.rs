use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::{self, Write as _},
};

use anyhow::Result;
use depgraph_store::{
    CoverageRecord, DiagnosticRecord, EdgeRecord, EvidenceRecord, FileCoverageRecord,
    GraphSnapshot, NodeRecord, ProfileMatrixRecord, ProfileRecord, SiteRecord,
    refresh_profile_matrix_view,
};
use serde::{Serialize, Serializer, ser::SerializeSeq};
use serde_json::Value;

use crate::query::{GraphQueryFilter, render_condition};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Dot,
    Mermaid,
    Graphml,
}

pub fn export(snapshot: &GraphSnapshot, format: ExportFormat) -> Result<String> {
    match format {
        ExportFormat::Json => export_json(snapshot),
        ExportFormat::Dot => Ok(export_dot(snapshot)),
        ExportFormat::Mermaid => Ok(export_mermaid(snapshot)),
        ExportFormat::Graphml => {
            let mut output = Vec::new();
            crate::graphml::write_graphml(snapshot, &mut output)?;
            Ok(String::from_utf8(output)?)
        }
    }
}

pub fn export_filtered(
    snapshot: &GraphSnapshot,
    format: ExportFormat,
    filter: &GraphQueryFilter,
) -> Result<String> {
    if filter.is_empty() {
        return export(snapshot, format);
    }
    let filtered = filter_snapshot(snapshot, filter);
    export(&filtered, format)
}

/// Render an export with the bounded metadata of a terminal partial analysis
/// attempt. Completed exports continue through [`export`] unchanged. The
/// metadata is kept as JSON so callers can expose only the attempt selector
/// and aggregate ledger, without leaking store paths or unbounded unit rows.
pub fn export_filtered_with_partial_metadata(
    snapshot: &GraphSnapshot,
    format: ExportFormat,
    filter: &GraphQueryFilter,
    partial: Option<&Value>,
) -> Result<String> {
    let filtered;
    let snapshot = if filter.is_empty() {
        snapshot
    } else {
        filtered = filter_snapshot(snapshot, filter);
        &filtered
    };
    let mut output = Vec::new();
    match format {
        ExportFormat::Json => write_json_with_partial_metadata(snapshot, &mut output, partial)?,
        ExportFormat::Dot => write_dot_with_partial_metadata(snapshot, &mut output, partial)?,
        ExportFormat::Mermaid => {
            write_mermaid_with_partial_metadata(snapshot, &mut output, partial)?
        }
        ExportFormat::Graphml => {
            write_graphml_with_partial_metadata(snapshot, &mut output, partial)?
        }
    }
    Ok(String::from_utf8(output)?)
}

/// Build the public, bounded projection used by partial exports and query
/// pages.  The unit ledger itself remains available through the Store API;
/// artifacts carry its aggregate so a consumer can distinguish an analyzed
/// prefix from a complete graph without receiving an unbounded payload.
pub fn partial_export_metadata(snapshot: &crate::service::SnapshotReadRequest) -> Option<Value> {
    let partial = snapshot.partial_metadata()?;
    let coverage = partial.analysis_coverage();
    Some(serde_json::json!({
        "contract_version": "depgraph-partial-result-v1",
        "attempt_id": partial.attempt_id(),
        "status": partial.status(),
        "analysis_complete": false,
        "analysis_coverage": coverage,
        "ledger": coverage,
    }))
}

pub fn export_filtered_to_writer<W: io::Write>(
    snapshot: &GraphSnapshot,
    format: ExportFormat,
    filter: &GraphQueryFilter,
    writer: &mut W,
) -> Result<()> {
    let filtered;
    let snapshot = if filter.is_empty() {
        snapshot
    } else {
        filtered = filter_snapshot(snapshot, filter);
        &filtered
    };
    match format {
        ExportFormat::Json => write_json(snapshot, writer),
        ExportFormat::Dot => write_dot(snapshot, writer),
        ExportFormat::Mermaid => write_mermaid(snapshot, writer),
        ExportFormat::Graphml => crate::graphml::write_graphml(snapshot, writer),
    }
}

pub fn export_graphml_filtered_to_writer<W: io::Write>(
    snapshot: &GraphSnapshot,
    filter: &GraphQueryFilter,
    writer: &mut W,
) -> Result<()> {
    if filter.is_empty() {
        return crate::graphml::write_graphml(snapshot, writer);
    }
    let filtered = filter_snapshot(snapshot, filter);
    crate::graphml::write_graphml(&filtered, writer)
}

pub fn filter_snapshot(snapshot: &GraphSnapshot, filter: &GraphQueryFilter) -> GraphSnapshot {
    if filter.is_empty() {
        return snapshot.clone();
    }
    let edges = snapshot
        .edges
        .iter()
        .filter(|edge| filter.matches_edge(snapshot, edge))
        .cloned()
        .collect::<Vec<_>>();
    let edge_ids = edges
        .iter()
        .map(|edge| edge.id.as_str())
        .collect::<BTreeSet<_>>();
    let site_ids = edges
        .iter()
        .filter_map(|edge| edge.site_id.as_deref())
        .collect::<BTreeSet<_>>();
    let node_ids = edges
        .iter()
        .flat_map(|edge| [edge.source.as_str(), edge.target.as_str()])
        .collect::<BTreeSet<_>>();
    let mut profile_ids = edges
        .iter()
        .map(|edge| edge.profile_id.as_str())
        .collect::<BTreeSet<_>>();
    loop {
        let before = profile_ids.len();
        let parents = snapshot
            .profiles
            .iter()
            .filter(|profile| profile_ids.contains(profile.id.as_str()))
            .filter_map(|profile| {
                profile
                    .properties
                    .get("parent_profile_id")
                    .and_then(serde_json::Value::as_str)
            })
            .collect::<Vec<_>>();
        profile_ids.extend(parents);
        if profile_ids.len() == before {
            break;
        }
    }
    let nodes = snapshot
        .nodes
        .iter()
        .filter(|node| node_ids.contains(node.id.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let sites = snapshot
        .sites
        .iter()
        .filter(|site| site_ids.contains(site.id.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let profiles = snapshot
        .profiles
        .iter()
        .filter(|profile| profile_ids.contains(profile.id.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let evidence = snapshot
        .evidence
        .iter()
        .filter(|evidence| {
            ((evidence.owner_type == "edge" && edge_ids.contains(evidence.owner_id.as_str()))
                || (evidence.owner_type == "site" && site_ids.contains(evidence.owner_id.as_str())))
                && filter.matches_evidence(evidence)
        })
        .cloned()
        .collect::<Vec<_>>();
    let diagnostics = snapshot
        .diagnostics
        .iter()
        .filter(|diagnostic| filter.matches_diagnostic(diagnostic))
        .cloned()
        .collect::<Vec<_>>();
    let mut coverage = snapshot.coverage.clone();
    coverage.profiles = profiles.len() as u64;
    if snapshot.profiles.iter().any(|profile| {
        profile
            .properties
            .get("analysis_unit_contract")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|contract| {
                matches!(
                    contract,
                    "depgraph-analysis-unit-v1" | "depgraph-analysis-unit-v2"
                )
            })
    }) && (profiles.len() != snapshot.profiles.len() || edges.len() != snapshot.edges.len())
    {
        // A whole-unit stage join is not evidence of completeness for a
        // projection containing only one stage. Keep the selected profiles'
        // own coverage as the upper bound for a filtered export.
        coverage.completeness.retain(|level| {
            !profiles.is_empty()
                && profiles.iter().all(|profile| {
                    profile
                        .coverage
                        .as_ref()
                        .is_some_and(|coverage| coverage.completeness.contains(level))
                })
        });
    }
    coverage.dependency_sites = sites.len() as u64;
    coverage.resolved = sites
        .iter()
        .filter(|site| site.resolution_status == "resolved")
        .count() as u64;
    coverage.candidates = sites
        .iter()
        .filter(|site| site.resolution_status == "candidates")
        .count() as u64;
    coverage.external = sites
        .iter()
        .filter(|site| site.resolution_status == "external")
        .count() as u64;
    coverage.unresolved = sites
        .iter()
        .filter(|site| site.resolution_status == "unresolved")
        .count() as u64;
    let mut filtered = GraphSnapshot {
        scan: snapshot.scan.clone(),
        profiles,
        nodes,
        sites,
        edges,
        evidence,
        diagnostics,
        adapter_logs: snapshot.adapter_logs.clone(),
        file_coverage: snapshot.file_coverage.clone(),
        analysis_dependency_coverage: snapshot.analysis_dependency_coverage.clone(),
        coverage,
        profile_matrix: snapshot.profile_matrix.clone(),
    };
    refresh_profile_matrix_view(&mut filtered);
    filtered
}

fn render_condition_cow(condition: &Value) -> Cow<'static, str> {
    if let Value::Object(map) = condition
        && map.len() == 2
        && let Some(Value::Array(items)) = map.get("conditions")
        && items.is_empty()
    {
        match map.get("op").and_then(Value::as_str) {
            Some("all") => return Cow::Borrowed("true"),
            Some("any") => return Cow::Borrowed("false"),
            _ => {}
        }
    }
    Cow::Owned(render_condition(condition))
}

#[derive(Serialize)]
struct ExportSiteRef<'a> {
    id: &'a str,
    source: &'a str,
    kind: &'a str,
    specifier: &'a Option<String>,
    profile_id: &'a str,
    resolution_status: &'a str,
    precision: &'a str,
    condition: &'a Value,
    target_ids: &'a [String],
    reason: &'a Option<String>,
    condition_text: Cow<'static, str>,
}

struct ExportSiteSlice<'a>(&'a [SiteRecord]);

impl Serialize for ExportSiteSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for site in self.0 {
            seq.serialize_element(&ExportSiteRef {
                id: &site.id,
                source: &site.source,
                kind: &site.kind,
                specifier: &site.specifier,
                profile_id: &site.profile_id,
                resolution_status: &site.resolution_status,
                precision: &site.precision,
                condition: &site.condition,
                target_ids: &site.target_ids,
                reason: &site.reason,
                condition_text: render_condition_cow(&site.condition),
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct ExportEdgeRef<'a> {
    id: &'a str,
    site_id: &'a Option<String>,
    source: &'a str,
    target: &'a str,
    kind: &'a str,
    phase: &'a str,
    environment: &'a str,
    profile_id: &'a str,
    resolution_status: &'a str,
    precision: &'a str,
    condition: &'a Value,
    generated: bool,
    condition_text: Cow<'static, str>,
}

struct ExportEdgeSlice<'a>(&'a [EdgeRecord]);

impl Serialize for ExportEdgeSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for edge in self.0 {
            seq.serialize_element(&ExportEdgeRef {
                id: &edge.id,
                site_id: &edge.site_id,
                source: &edge.source,
                target: &edge.target,
                kind: &edge.kind,
                phase: &edge.phase,
                environment: &edge.environment,
                profile_id: &edge.profile_id,
                resolution_status: &edge.resolution_status,
                precision: &edge.precision,
                condition: &edge.condition,
                generated: edge.generated,
                condition_text: render_condition_cow(&edge.condition),
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct JsonExportGraphRef<'a> {
    profiles: &'a [ProfileRecord],
    nodes: &'a [NodeRecord],
    sites: ExportSiteSlice<'a>,
    edges: ExportEdgeSlice<'a>,
    evidence: &'a [EvidenceRecord],
    diagnostics: &'a [DiagnosticRecord],
    file_coverage: &'a [FileCoverageRecord],
    coverage: &'a CoverageRecord,
    profile_matrix: &'a ProfileMatrixRecord,
}

#[derive(Serialize)]
struct JsonExportEnvelope<'a> {
    schema_version: &'static str,
    command: &'static str,
    graph: JsonExportGraphRef<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    partial: Option<&'a Value>,
}

fn export_json(snapshot: &GraphSnapshot) -> Result<String> {
    let mut output = Vec::new();
    write_json(snapshot, &mut output)?;
    Ok(String::from_utf8(output)?)
}

fn write_json<W: io::Write>(snapshot: &GraphSnapshot, writer: &mut W) -> Result<()> {
    write_json_with_partial_metadata(snapshot, writer, None)
}

fn write_json_with_partial_metadata<W: io::Write>(
    snapshot: &GraphSnapshot,
    writer: &mut W,
    partial: Option<&Value>,
) -> Result<()> {
    // Attempt identity, timestamps, absolute checkout roots, and worker logs
    // deliberately stay in `doctor`/the evidence store. This content envelope
    // is reproducible across scans of the same repository state.
    let envelope = JsonExportEnvelope {
        schema_version: "1.0",
        command: "export",
        graph: JsonExportGraphRef {
            profiles: &snapshot.profiles,
            nodes: &snapshot.nodes,
            sites: ExportSiteSlice(&snapshot.sites),
            edges: ExportEdgeSlice(&snapshot.edges),
            evidence: &snapshot.evidence,
            diagnostics: &snapshot.diagnostics,
            file_coverage: &snapshot.file_coverage,
            coverage: &snapshot.coverage,
            profile_matrix: &snapshot.profile_matrix,
        },
        partial,
    };
    let mut buffered = io::BufWriter::with_capacity(64 * 1024, writer);
    serde_json::to_writer_pretty(&mut buffered, &envelope)?;
    buffered.flush()?;
    Ok(())
}

fn export_dot(snapshot: &GraphSnapshot) -> String {
    let mut output = Vec::new();
    write_dot(snapshot, &mut output).expect("writing a graph export to memory cannot fail");
    String::from_utf8(output).expect("DOT export is UTF-8")
}

fn write_dot<W: io::Write>(snapshot: &GraphSnapshot, output: &mut W) -> Result<()> {
    write_dot_with_partial_metadata(snapshot, output, None)
}

fn write_dot_with_partial_metadata<W: io::Write>(
    snapshot: &GraphSnapshot,
    output: &mut W,
    partial: Option<&Value>,
) -> Result<()> {
    if let Some(partial) = partial {
        writeln!(
            output,
            "// depgraph-partial: {}",
            depgraph_protocol::canonical_json(partial)
        )?;
    }
    output.write_all(b"digraph depgraph {\n  rankdir=LR;\n")?;
    let observation_status = edge_observation_status(snapshot);
    for node in &snapshot.nodes {
        writeln!(
            output,
            "  \"{}\" [label=\"{}\\n({})\"];",
            dot_escape(&node.id),
            dot_escape(&node.display_name),
            dot_escape(&node.kind)
        )?;
    }
    for edge in &snapshot.edges {
        let observed = observation_status
            .get(edge.id.as_str())
            .map(|status| format!("; observed={status}"))
            .unwrap_or_default();
        let label = format!(
            "{} [{}; {}; {}; {}; {}{}]",
            edge.kind,
            edge.phase,
            edge.resolution_status,
            edge.precision,
            edge.profile_id,
            render_condition(&edge.condition),
            observed,
        );
        writeln!(
            output,
            "  \"{}\" -> \"{}\" [label=\"{}\"];",
            dot_escape(&edge.source),
            dot_escape(&edge.target),
            dot_escape(&label)
        )?;
    }
    output.write_all(b"}\n")?;
    Ok(())
}

fn export_mermaid(snapshot: &GraphSnapshot) -> String {
    let mut output = Vec::new();
    write_mermaid(snapshot, &mut output).expect("writing a graph export to memory cannot fail");
    String::from_utf8(output).expect("Mermaid export is UTF-8")
}

fn write_mermaid<W: io::Write>(snapshot: &GraphSnapshot, output: &mut W) -> Result<()> {
    write_mermaid_with_partial_metadata(snapshot, output, None)
}

fn write_mermaid_with_partial_metadata<W: io::Write>(
    snapshot: &GraphSnapshot,
    output: &mut W,
    partial: Option<&Value>,
) -> Result<()> {
    if let Some(partial) = partial {
        writeln!(
            output,
            "%% depgraph-partial: {}",
            depgraph_protocol::canonical_json(partial)
        )?;
    }
    output.write_all(b"flowchart LR\n")?;
    let observation_status = edge_observation_status(snapshot);
    for (index, node) in snapshot.nodes.iter().enumerate() {
        writeln!(
            output,
            "  n{index}[\"{}\\n({})\"]",
            mermaid_escape(&node.display_name),
            mermaid_escape(&node.kind)
        )?;
    }
    let indexes = snapshot
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id.as_str(), index))
        .collect::<std::collections::BTreeMap<_, _>>();
    let profiles = write_mermaid_profiles(&snapshot.edges, output)?;
    for edge in &snapshot.edges {
        if let (Some(source), Some(target)) = (
            indexes.get(edge.source.as_str()),
            indexes.get(edge.target.as_str()),
        ) {
            let observed = observation_status
                .get(edge.id.as_str())
                .map(|status| format!("; observed={status}"))
                .unwrap_or_default();
            writeln!(
                output,
                "  n{source} -->|\"{} [{}; {}; {}; {}; {}{}]\"| n{target}",
                mermaid_escape(&edge.kind),
                mermaid_escape(&edge.phase),
                mermaid_escape(&edge.resolution_status),
                mermaid_escape(&edge.precision),
                profiles[edge.profile_id.as_str()],
                mermaid_escape(&render_condition(&edge.condition)),
                mermaid_escape(&observed)
            )?;
        }
    }
    Ok(())
}

fn write_graphml_with_partial_metadata(
    snapshot: &GraphSnapshot,
    output: &mut Vec<u8>,
    partial: Option<&Value>,
) -> Result<()> {
    if partial.is_none() {
        return crate::graphml::write_graphml(snapshot, output);
    }
    let mut graphml = Vec::new();
    crate::graphml::write_graphml(snapshot, &mut graphml)?;
    let metadata = depgraph_protocol::canonical_json(partial.expect("checked above"));
    // XML declarations must remain the first bytes. Escaping only the second
    // hyphen of a repeated pair keeps arbitrary error text from forming the
    // forbidden `--` sequence while preserving the JSON value if the comment
    // is extracted.
    let comment = format!(
        "<!-- depgraph-partial: {} -->\n",
        metadata.replace("--", "-\\u002d")
    );
    let declaration_end = graphml
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    output.extend_from_slice(&graphml[..declaration_end]);
    output.extend_from_slice(comment.as_bytes());
    output.extend_from_slice(&graphml[declaration_end..]);
    Ok(())
}

fn edge_observation_status(snapshot: &GraphSnapshot) -> BTreeMap<&str, &str> {
    snapshot
        .profile_matrix
        .correlations
        .iter()
        .filter(|correlation| correlation.status != "unobserved")
        .flat_map(|correlation| {
            correlation
                .edge_ids_by_phase
                .values()
                .flatten()
                .map(move |edge_id| (edge_id.as_str(), correlation.status.as_str()))
        })
        .collect()
}

fn dot_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Writes a comment with a short name for each profile of `edges`, and returns
/// the names. A profile ID in the label of every edge would fill most of the
/// text that Mermaid renders.
pub(crate) fn write_mermaid_profiles<'a, W: io::Write>(
    edges: &'a [EdgeRecord],
    output: &mut W,
) -> Result<BTreeMap<&'a str, String>> {
    let ids = edges
        .iter()
        .map(|edge| edge.profile_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut names = BTreeMap::new();
    for (index, id) in ids.into_iter().enumerate() {
        let name = format!("p{}", index + 1);
        writeln!(output, "  %% {name} = {}", id.replace('\n', " "))?;
        names.insert(id, name);
    }
    Ok(names)
}

/// Mermaid reads a character code as `#124;`, without the `&` of HTML.
pub(crate) fn mermaid_escape(value: &str) -> String {
    value
        .replace('#', "#35;")
        .replace('&', "&amp;")
        .replace('|', "#124;")
        .replace('`', "#96;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use depgraph_store::{
        CoverageRecord, EdgeRecord, GraphSnapshot, NodeRecord, ProfileCorrelationRecord, ScanRecord,
    };
    use serde_json::json;

    #[test]
    fn analysis_unit_profile_filter_does_not_inherit_the_whole_scan_join() -> Result<()> {
        let mut store = depgraph_store::Store::open_in_memory()?;
        store.start_scan("filter-stages", std::path::Path::new("/tmp/project"), false)?;
        let mut snapshot = store.load_snapshot("filter-stages")?;
        snapshot.coverage.completeness = vec!["syntax-complete".into(), "semantic-complete".into()];
        for stage in ["syntax", "semantic"] {
            let coverage = CoverageRecord {
                profiles: 1,
                completeness: if stage == "syntax" {
                    vec!["syntax-complete".into()]
                } else {
                    vec!["syntax-complete".into(), "semantic-complete".into()]
                },
                ..CoverageRecord::default()
            };
            snapshot.profiles.push(serde_json::from_value(json!({
                "id":stage,"language":"go","features":[],"environment":{},
                "properties":{"analysis_unit_contract":"depgraph-analysis-unit-v1",
                    "analysis_unit_id":"unit","analysis_unit_root":".","analysis_stage":stage},
                "coverage":coverage
            }))?);
            snapshot.edges.push(EdgeRecord {
                id: format!("edge:{stage}"),
                site_id: None,
                source: "a".into(),
                target: "b".into(),
                kind: "contains".into(),
                phase: "source".into(),
                environment: "test".into(),
                profile_id: stage.into(),
                resolution_status: "resolved".into(),
                precision: "exact".into(),
                condition: json!({"op":"all","conditions":[]}),
                generated: false,
            });
        }
        let filter = GraphQueryFilter::new(vec![], vec!["syntax".into()], vec![], vec![])?;
        let filtered = filter_snapshot(&snapshot, &filter);
        assert_eq!(filtered.coverage.completeness, ["syntax-complete"]);
        assert_eq!(snapshot.coverage.completeness.len(), 2);
        Ok(())
    }

    #[test]
    fn partial_export_metadata_is_present_in_every_format() -> Result<()> {
        let mut store = depgraph_store::Store::open_in_memory()?;
        store.start_scan(
            "partial-export",
            std::path::Path::new("/tmp/project"),
            false,
        )?;
        let snapshot = store.load_snapshot("partial-export")?;
        let metadata = json!({
            "contract_version": "depgraph-partial-result-v1",
            "attempt_id": "partial-export",
            "status": "failed",
            "analysis_complete": false,
            "analysis_coverage": {
                "expected_units": 2,
                "completed_units": 1,
                "failed_units": 1,
                "complete": false
            },
            "ledger": {"expected_units": 2, "completed_units": 1}
        });
        for format in [
            ExportFormat::Json,
            ExportFormat::Dot,
            ExportFormat::Mermaid,
            ExportFormat::Graphml,
        ] {
            let output = export_filtered_with_partial_metadata(
                &snapshot,
                format,
                &GraphQueryFilter::default(),
                Some(&metadata),
            )?;
            assert!(output.contains("partial-export"), "{format:?}");
            assert!(output.contains("analysis_complete"), "{format:?}");
        }
        let json_output = export_filtered_with_partial_metadata(
            &snapshot,
            ExportFormat::Json,
            &GraphQueryFilter::default(),
            Some(&metadata),
        )?;
        let value: serde_json::Value = serde_json::from_str(&json_output)?;
        assert_eq!(value["partial"]["analysis_complete"], false);
        Ok(())
    }

    #[test]
    fn empty_exports_are_stable() -> Result<()> {
        let snapshot = GraphSnapshot {
            scan: ScanRecord {
                id: "scan".to_owned(),
                root: "/tmp".to_owned(),
                status: "completed".to_owned(),
                strict: false,
                started_at: "now".to_owned(),
                completed_at: Some("now".to_owned()),
                project_code_executed: false,
                error: None,
                parent_snapshot_id: None,
                source_revision: None,
                health_policy_config_digest: None,
                health_analyzer_version: None,
                health_finding_contract_version: None,
            },
            profiles: Vec::new(),
            nodes: Vec::new(),
            sites: Vec::new(),
            edges: Vec::new(),
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: depgraph_store::ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        };
        assert_eq!(
            export(&snapshot, ExportFormat::Dot)?,
            "digraph depgraph {\n  rankdir=LR;\n}\n"
        );
        assert_eq!(export(&snapshot, ExportFormat::Mermaid)?, "flowchart LR\n");
        let first = export(&snapshot, ExportFormat::Json)?;
        let mut second_snapshot = snapshot.clone();
        second_snapshot.scan.id = "another-scan".to_owned();
        second_snapshot.scan.root = "/different/checkout".to_owned();
        second_snapshot.scan.started_at = "later".to_owned();
        let second = export(&second_snapshot, ExportFormat::Json)?;
        assert_eq!(first, second);
        assert!(!first.contains("another-scan"));
        assert!(!first.contains("/tmp"));
        assert_eq!(
            mermaid_escape("a|`<b>&#124;"),
            "a#124;#96;&lt;b&gt;&amp;#35;124;"
        );

        let mut layered = snapshot;
        layered.nodes = ["a", "b"]
            .into_iter()
            .map(|id| NodeRecord {
                id: id.to_owned(),
                kind: "file".to_owned(),
                locator: id.to_owned(),
                display_name: id.to_owned(),
                properties: json!({}),
            })
            .collect();
        layered.edges = ["build", "source"]
            .into_iter()
            .map(|phase| EdgeRecord {
                id: format!("edge:{phase}"),
                site_id: Some(format!("site:{phase}")),
                source: "a".to_owned(),
                target: "b".to_owned(),
                kind: "imports".to_owned(),
                phase: phase.to_owned(),
                environment: "server".to_owned(),
                profile_id: "web:server".to_owned(),
                resolution_status: "resolved".to_owned(),
                precision: if phase == "build" {
                    "observed"
                } else {
                    "exact"
                }
                .to_owned(),
                condition: json!({"op":"all","conditions":[]}),
                generated: phase == "build",
            })
            .collect();
        layered.edges[1].profile_id = "web:client".to_owned();
        let dot = export(&layered, ExportFormat::Dot)?;
        let mermaid = export(&layered, ExportFormat::Mermaid)?;
        assert!(dot.contains("imports [build; resolved; observed; web:server; true]"));
        assert!(dot.contains("imports [source; resolved; exact; web:client; true]"));
        assert!(mermaid.contains("imports [build; resolved; observed; p2; true]"));
        assert!(mermaid.contains("imports [source; resolved; exact; p1; true]"));
        assert_eq!(mermaid.matches("%% p1 = web:client\n").count(), 1);
        assert_eq!(mermaid.matches("%% p2 = web:server\n").count(), 1);
        layered.profile_matrix.correlations = vec![ProfileCorrelationRecord {
            id: "correlation".to_owned(),
            effective_profile_id: "effective-profile".to_owned(),
            source: "a".to_owned(),
            kind: "import".to_owned(),
            specifier: "./b".to_owned(),
            status: "matched".to_owned(),
            condition_union: json!({"op":"all","conditions":[]}),
            conditions_by_phase: BTreeMap::new(),
            targets_by_phase: BTreeMap::new(),
            resolutions_by_phase: BTreeMap::new(),
            site_ids_by_phase: BTreeMap::new(),
            edge_ids_by_phase: BTreeMap::from([
                ("build".to_owned(), vec!["edge:build".to_owned()]),
                ("static".to_owned(), vec!["edge:source".to_owned()]),
            ]),
            difference_reasons: Vec::new(),
            diagnostic_id: None,
        }];
        let observed_dot = export(&layered, ExportFormat::Dot)?;
        let observed_mermaid = export(&layered, ExportFormat::Mermaid)?;
        assert_eq!(observed_dot.matches("observed=matched").count(), 2);
        assert_eq!(observed_mermaid.matches("observed=matched").count(), 2);

        layered.profile_matrix.correlations[0].status = "unobserved".to_owned();
        assert!(!export(&layered, ExportFormat::Dot)?.contains("observed="));
        assert!(!export(&layered, ExportFormat::Mermaid)?.contains("observed="));
        let first = export(&layered, ExportFormat::Json)?;
        layered.edges.reverse();
        layered.edges.sort_by(|left, right| left.id.cmp(&right.id));
        assert_eq!(first, export(&layered, ExportFormat::Json)?);
        Ok(())
    }
}
