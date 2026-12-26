use crate::cli_args::ImpactFormat;
use crate::output::{display_list, print_graph_structured};
use anyhow::{Context, Result};
use depgraph_core::report::{
    PrImpact, render_changed_set_impact_html, render_impact_html, render_pr_impact_markdown,
};
use depgraph_core::service::SnapshotReadRequest;
use depgraph_core::symbol_rollup::SymbolRollup;
use depgraph_core::{
    AffectedTestsResult, BoundedQueryPlan, BoundedQueryResult, ChangedSetImpactResult,
    DeletedImpactResult, GitChange, ImpactResult, TypedProjection,
};
use depgraph_protocol::canonical_json;

const CHANGED_PATH_UNMAPPED_DIAGNOSTIC: &str = "changed_path_unmapped";

pub(crate) fn print_query_plan(plan: &BoundedQueryPlan, json: bool) -> Result<()> {
    if json {
        println!("{}", canonical_json(&serde_json::to_value(plan)?));
        return Ok(());
    }
    println!(
        "query explain: {}",
        if plan.admitted {
            "admitted"
        } else {
            "rejected"
        }
    );
    println!("schema: {}", plan.schema_version);
    println!("contract: {}", plan.contract_version);
    println!("limits: {}", plan.limit_version);
    println!("typed AST: {}", plan.typed_ast_digest);
    println!("snapshot: {}", plan.snapshot_id);
    println!("graph: {}", plan.graph_digest);
    println!("plan: {}", plan.plan_digest);
    println!(
        "redacted typed AST: {}",
        canonical_json(&plan.redacted_typed_ast_shape)
    );
    println!(
        "snapshot statistics: {}",
        canonical_json(&serde_json::to_value(&plan.snapshot_statistics)?)
    );
    for (index, operator) in plan.operators.iter().enumerate() {
        let operator_name = serde_json::to_value(operator.operator)?
            .as_str()
            .context("bounded query operator name is not a string")?
            .to_owned();
        println!(
            "operator {}: {} rows={} visits={} tests={} bytes={} cost={}",
            index + 1,
            operator_name,
            operator.worst_case_rows,
            operator.worst_case_visits,
            operator.worst_case_tests,
            operator.worst_case_serialized_bytes,
            operator.cost,
        );
    }
    println!(
        "cardinality: {}",
        canonical_json(&serde_json::to_value(&plan.cardinality_inputs)?)
    );
    println!(
        "bounds: {}",
        canonical_json(&serde_json::to_value(&plan.bounds)?)
    );
    println!(
        "hard limits: {}",
        canonical_json(&serde_json::to_value(plan.limits)?)
    );
    for reason in &plan.reasons {
        println!(
            "rejected [{}] {} observed={} limit={}; remediation={}",
            reason.code, reason.resource, reason.observed, reason.limit, reason.remediation
        );
    }
    Ok(())
}

pub(crate) fn print_query_result(
    projections: &[TypedProjection],
    result: &BoundedQueryResult,
    json: bool,
) -> Result<()> {
    if json {
        println!("{}", canonical_json(&serde_json::to_value(result)?));
        return Ok(());
    }
    println!("query: complete");
    println!("schema: {}", result.schema_version);
    println!("contract: {}", result.contract_version);
    println!("snapshot: {}", result.snapshot_id);
    println!("graph: {}", result.graph_digest);
    println!("plan: {}", result.plan_digest);
    println!("result: {}", result.result_digest);
    println!("rows: {}", result.rows.len());
    for (row_index, row) in result.rows.iter().enumerate() {
        println!("row {}:", row_index + 1);
        for (projection, value) in projections.iter().zip(row) {
            println!(
                "  {}: {}",
                query_projection_label(projection),
                canonical_json(value)
            );
        }
    }
    println!(
        "metrics: sources={} states={} edges={} sites={} evidence={} output_bytes={} memory_bytes={}",
        result.metrics.source_node_tests,
        result.metrics.traversal_states,
        result.metrics.edge_tests,
        result.metrics.site_tests,
        result.metrics.evidence_tests,
        result.metrics.serialized_output_bytes,
        result.metrics.working_memory_bytes,
    );
    Ok(())
}

fn query_projection_label(projection: &TypedProjection) -> String {
    match projection {
        TypedProjection::Binding(binding) => binding.name.clone(),
        TypedProjection::Field(field) => format!("{}.{}", field.binding, field.field),
    }
}

/// Prints the file-level rollup of the selector's symbol dependencies
/// (Issue #623): one line per other file with its edge count by kind.
pub(crate) fn print_symbol_rollup(rollup: &SymbolRollup) {
    println!(
        "symbol rollup: status={}; files={}/{}; attributed_edges={}; unattributed_edges={}; owned_nodes={}",
        rollup.status.as_str(),
        rollup.files.len(),
        rollup.total_files,
        rollup.attributed_edges,
        rollup.unattributed_edges,
        rollup.owned_nodes,
    );
    for file in &rollup.files {
        let kinds = file
            .edge_kinds
            .iter()
            .map(|kind| format!("{}={}", kind.kind, kind.edge_count))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "  {} edges={} [{}]{}",
            file.path,
            file.edge_count,
            kinds,
            if file.file_edge {
                ""
            } else {
                " (no file edge)"
            }
        );
    }
}

/// Readable names of the nodes an edge line can name, by node ID.
#[derive(Default)]
pub(crate) struct NodeLabels<'a>(std::collections::HashMap<&'a str, String>);

impl<'a> NodeLabels<'a> {
    pub(crate) fn new(nodes: impl IntoIterator<Item = &'a depgraph_store::NodeRecord>) -> Self {
        let mut labels = Self::default();
        for node in nodes {
            if let Some(label) = node_label(node) {
                labels.0.entry(node.id.as_str()).or_insert(label);
            }
        }
        labels
    }

    /// The node ID followed by its label, when there is one.
    pub(crate) fn display(&self, id: &str) -> String {
        match self.0.get(id) {
            Some(label) => format!("{id} ({label})"),
            None => id.to_owned(),
        }
    }
}

/// The repository-relative path of a file node, or the display name of any
/// other node with the file that defines it. File nodes take the path from
/// their `path` property or `file:<path>` locator, as the Agent node
/// projection does (Issue #566).
fn node_label(node: &depgraph_store::NodeRecord) -> Option<String> {
    let property = |key: &str| {
        node.properties
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
    };
    if node.kind == "file" {
        return property("path")
            .or_else(|| {
                node.locator
                    .strip_prefix("file:")
                    .map(|path| path.strip_prefix("//").unwrap_or(path))
                    .filter(|path| !path.is_empty())
            })
            .map(str::to_owned);
    }
    let name = Some(node.display_name.as_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(node.locator.as_str());
    if name.is_empty() {
        return None;
    }
    Some(match property("source_path").or_else(|| property("path")) {
        Some(path) if path != name => format!("{name} in {path}"),
        _ => name.to_owned(),
    })
}

pub(crate) fn print_path_steps(steps: &[depgraph_core::query::PathStep], labels: &NodeLabels<'_>) {
    for step in steps {
        let edge = &step.edge;
        println!(
            "{} --{} [{}; {}; {}; {}]--> {}",
            labels.display(&edge.source),
            edge.kind,
            edge.phase,
            edge.resolution_status,
            edge.precision,
            edge.profile_id,
            labels.display(&edge.target)
        );
        println!("    condition: {}", step.condition_text);
        print_profile_correlation(step, "    ");
        print_evidence(&step.evidence, "    ");
    }
}

pub(crate) fn print_why_steps(steps: &[depgraph_core::query::PathStep], labels: &NodeLabels<'_>) {
    for step in steps {
        println!(
            "  --{} [{}; {}; {}; {}]--> {}",
            step.edge.kind,
            step.edge.phase,
            step.edge.resolution_status,
            step.edge.precision,
            step.edge.profile_id,
            labels.display(&step.edge.target)
        );
        println!("      condition: {}", step.condition_text);
        print_profile_correlation(step, "      ");
        print_evidence(&step.evidence, "      ");
    }
}

fn display_change_path(change: &GitChange) -> String {
    display_old_new_path(change.old_path.as_deref(), change.new_path.as_deref())
}

fn display_old_new_path(old_path: Option<&str>, new_path: Option<&str>) -> String {
    match (old_path, new_path) {
        (Some(old), Some(new)) => format!("{old} -> {new}"),
        (Some(old), None) => old.to_owned(),
        (None, Some(new)) => new.to_owned(),
        (None, None) => "unknown".to_owned(),
    }
}

fn display_impact_depth(depth: Option<usize>) -> String {
    depth
        .map(|depth| depth.to_string())
        .unwrap_or_else(|| "unbounded".to_owned())
}

pub(crate) fn print_impact(
    snapshot: &SnapshotReadRequest,
    impact: PrImpact<'_>,
    format: ImpactFormat,
) -> Result<()> {
    if snapshot.is_partial() && matches!(format, ImpactFormat::Markdown | ImpactFormat::Html) {
        eprintln!(
            "partial analysis: {} (only analyzed dependencies are available)",
            snapshot.scan_id()
        );
    }
    match format {
        ImpactFormat::Markdown => print!("{}", render_pr_impact_markdown(impact)),
        ImpactFormat::Html => match impact {
            PrImpact::Root(result) => print!("{}", render_impact_html(result)),
            PrImpact::ChangedSet(result) => print!("{}", render_changed_set_impact_html(result)),
        },
        ImpactFormat::Json | ImpactFormat::Text => {
            let json = matches!(format, ImpactFormat::Json);
            let complete = match impact {
                PrImpact::Root(result) => result.complete,
                PrImpact::ChangedSet(result) => result.complete,
            };
            if !json && !complete {
                println!("partial result: traversal stopped at the node or edge limit");
            }
            match impact {
                PrImpact::Root(result) => {
                    print_graph_structured("impact", snapshot, result, json)?;
                    if !json {
                        print_human_impact(result);
                    }
                }
                PrImpact::ChangedSet(result) => {
                    print_graph_structured("impact", snapshot, result, json)?;
                    if !json {
                        print_human_changed_set_impact(result);
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn print_deleted_impact(result: &DeletedImpactResult) {
    println!(
        "deleted impact: base={} target={} deleted_nodes={} impacts={}",
        result.base_scan_id,
        result.target_scan_id.as_deref().unwrap_or("unknown"),
        result.deleted_nodes.len(),
        result.impacts.len()
    );
    for node in &result.deleted_nodes {
        println!("deleted: {} {} id:{}", node.kind, node.locator, node.id);
    }
    for hit in &result.impacts {
        let present = match hit.still_present_in_target {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        };
        println!(
            "dependent: {} id:{} deleted_node_id={} depth={} still_present_in_target={present}",
            hit.node.locator, hit.node.id, hit.deleted_node_id, hit.depth
        );
    }
    for path in &result.unmapped_paths {
        println!("unmapped: {path}");
    }
}

pub(crate) fn print_affected_tests(result: &AffectedTestsResult) -> Result<()> {
    println!(
        "affected tests: complete={} tests={} files={}",
        result.complete,
        result.tests.len(),
        result.file_paths.len()
    );
    for test in &result.tests {
        println!(
            "  {} {} id:{} depth={} reached_from={}",
            test.language,
            test.file_path.as_deref().unwrap_or("unknown"),
            test.node_id,
            test.depth,
            display_list(&test.reached_from)
        );
    }
    for path in &result.unmapped_test_files {
        println!("unmapped file: {path}");
    }
    for hint in &result.run_hints {
        println!("run hint: {}", serde_json::to_string(hint)?);
    }
    Ok(())
}

fn print_human_changed_set_impact(result: &ChangedSetImpactResult) {
    let changed_set = &result.changed_set;
    let mapped_paths = result
        .mappings
        .iter()
        .filter(|mapping| !mapping.correlated_node_ids.is_empty())
        .count();
    if changed_set.requested_ref.is_empty() {
        print!("impact path set:");
    } else {
        print!(
            "impact changed set: ref={} resolved={} merge_base={} head={}",
            changed_set.requested_ref,
            changed_set.resolved_ref,
            changed_set.merge_base,
            changed_set.head
        );
    }
    println!(
        " paths={} mapped_paths={} unmapped={} changed_nodes={}",
        changed_set.changes.len(),
        mapped_paths,
        result.unmapped.len(),
        result.changed_nodes.len(),
    );
    println!(
        "result: complete={} impacts={} depth={} profiles={} conditions={}",
        result.complete,
        result.impacts.len(),
        display_impact_depth(result.filters.depth),
        display_list(&result.filters.profiles),
        display_list(&result.filters.conditions),
    );
    for impact in &result.impacts {
        println!(
            "  {} {} {} id:{} from={}",
            impact.depth,
            impact.node.kind,
            impact.node.locator,
            impact.node.id,
            display_list(&impact.changed_paths),
        );
    }
    if !result.unmapped.is_empty() {
        println!("unmapped:");
        for change in &result.unmapped {
            println!(
                "  {} {} ({})",
                change.status,
                display_old_new_path(change.old_path.as_deref(), change.new_path.as_deref()),
                change.reason,
            );
        }
    }
    // Unmapped paths are listed above; repeating their diagnostics adds noise.
    for diagnostic in result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code != CHANGED_PATH_UNMAPPED_DIAGNOSTIC)
    {
        println!("diagnostic [{}] {}", diagnostic.code, diagnostic.message);
    }
}

fn print_human_impact(result: &ImpactResult) {
    println!(
        "impact focus: {} ({}, id:{})",
        result.root.locator, result.root.kind, result.root.id
    );
    if let Some(changed_set) = &result.changed_set {
        println!(
            "git changed set: ref={} resolved={} merge_base={} head={} paths={} mapped_nodes={}",
            changed_set.requested_ref,
            changed_set.resolved_ref,
            changed_set.merge_base,
            changed_set.head,
            changed_set.changes.len(),
            result.changed_nodes.len()
        );
        for mapping in &result.mappings {
            let path = display_change_path(&mapping.change);
            println!(
                "  {} {} sources={} old_nodes={} new_nodes={} correlated_nodes={}",
                mapping.change.status,
                path,
                display_list(&mapping.change.sources),
                display_list(&mapping.old_node_ids),
                display_list(&mapping.new_node_ids),
                display_list(&mapping.correlated_node_ids),
            );
        }
    } else {
        println!("change root: selected node");
    }
    println!(
        "result: impacted={} complete={} impacts={} depth={} profiles={} conditions={}",
        match (result.root_impacted, result.complete) {
            (true, _) => "true",
            (false, true) => "false",
            (false, false) => "unknown",
        },
        result.complete,
        result.impacts.len(),
        result
            .filters
            .depth
            .map(|depth| depth.to_string())
            .unwrap_or_else(|| "unbounded".to_owned()),
        display_list(&result.filters.profiles),
        display_list(&result.filters.conditions),
    );
    if !result.root_impacted && result.complete {
        println!("selected node is not affected by the mapped changed set");
    }
    let labels = NodeLabels::new(
        std::iter::once(&result.root)
            .chain(&result.changed_nodes)
            .chain(result.impacts.iter().map(|impact| &impact.node)),
    );
    for impact in &result.impacts {
        println!(
            "{} ({}, id:{}) depth={} changed_node={}",
            impact.node.locator,
            impact.node.kind,
            impact.node.id,
            impact.depth,
            impact.changed_node_id,
        );
        print_why_steps(&impact.dependency_path, &labels);
    }
    for diagnostic in &result.diagnostics {
        println!("diagnostic [{}] {}", diagnostic.code, diagnostic.message);
    }
}

fn print_profile_correlation(step: &depgraph_core::query::PathStep, indent: &str) {
    if let (Some(effective_profile), Some(status)) = (
        step.effective_profile_id.as_deref(),
        step.correlation_status.as_deref(),
    ) {
        let differences = if step.observed_difference_reasons.is_empty() {
            "none".to_owned()
        } else {
            step.observed_difference_reasons.join(",")
        };
        println!(
            "{indent}effective profile {effective_profile}: observed={status}; differences={differences}"
        );
        for (phase, coverage) in &step.phase_coverage {
            println!(
                "{indent}phase {phase}: {} sites/{} edges/{} evidence",
                coverage.sites, coverage.edges, coverage.evidence
            );
        }
    }
}

fn print_evidence(evidence: &[depgraph_store::EvidenceRecord], indent: &str) {
    for evidence in evidence {
        println!(
            "{indent}evidence {} {}:{}:{}-{}:{} via {}@{}{}",
            evidence.kind,
            evidence.path,
            evidence.start_line,
            evidence.start_column,
            evidence.end_line,
            evidence.end_column,
            evidence.extractor,
            evidence.extractor_version,
            evidence
                .detail
                .as_deref()
                .map(|detail| format!(" ({detail})"))
                .unwrap_or_default()
        );
    }
}
