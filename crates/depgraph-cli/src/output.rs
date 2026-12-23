use anyhow::{Context, Result};
use depgraph_core::service::{AnalysisDegradation, SnapshotReadRequest};
use depgraph_core::symbol_rollup::SymbolRollup;
use depgraph_core::{InteractiveQueryPage, UnresolvedResult, render_condition};
use depgraph_protocol::canonical_json;
use serde::Serialize;

#[derive(Serialize)]
struct CommandEnvelope<'a, T: Serialize> {
    schema_version: &'static str,
    command: &'static str,
    scan_id: String,
    data: &'a T,
}

#[derive(Serialize)]
struct SnapshotCommandEnvelope<'a, T: Serialize> {
    schema_version: &'static str,
    command: &'static str,
    data: &'a T,
}

fn partial_query_metadata(snapshot: &SnapshotReadRequest) -> Option<serde_json::Value> {
    snapshot.partial_metadata().map(|partial| {
        serde_json::json!({
            "contract_version":"depgraph-partial-result-v1",
            "attempt_id":partial.attempt_id(), "status":partial.status(),
            "analysis_complete":false, "analysis_coverage":partial.analysis_coverage(),
        })
    })
}

pub(crate) fn partial_page_budget(
    snapshot: &SnapshotReadRequest,
    max_bytes: usize,
) -> Result<usize> {
    let reserved =
        partial_query_metadata(snapshot).map_or(0, |metadata| canonical_json(&metadata).len() + 32);
    max_bytes
        .checked_sub(reserved)
        .context("partial analysis metadata exceeds the output budget")
}

/// Page budget of a dependency list: the partial metadata and the degraded
/// profiles are added after page selection, so both are reserved first
/// (Issue #579).
pub(crate) fn dependency_page_budget(
    snapshot: &SnapshotReadRequest,
    degradations: &[AnalysisDegradation],
    rollup: Option<&SymbolRollup>,
    max_bytes: usize,
) -> Result<usize> {
    let mut budget = partial_page_budget(snapshot, max_bytes)?;
    // The symbol rollup is added after page selection as well (Issue #623).
    if let Some(rollup) = rollup {
        let reserved =
            canonical_json(&serde_json::to_value(rollup)?).len() + "symbol_rollup".len() + 32;
        budget = budget
            .checked_sub(reserved)
            .context("symbol rollup exceeds the output budget")?;
    }
    if degradations.is_empty() {
        return Ok(budget);
    }
    // The value and its key, with the same slack partial metadata reserves for
    // the separators and a longer serialized_output_bytes.
    let reserved = canonical_json(&serde_json::to_value(degradations)?).len()
        + "analysis_degradations".len()
        + 32;
    budget
        .checked_sub(reserved)
        .context("analysis degradation metadata exceeds the output budget")
}

pub(crate) fn print_graph_page<T: Serialize>(
    page: &InteractiveQueryPage<T>,
    json_output: bool,
    snapshot: &SnapshotReadRequest,
    max_bytes: usize,
) -> Result<()> {
    print_dependency_page(page, json_output, snapshot, max_bytes, &[], None)
}

/// Prints a line per profile analyzed in a less precise mode (Issue #579).
fn print_analysis_degradation_notice(degradations: &[AnalysisDegradation]) {
    for degradation in degradations {
        println!(
            "degraded analysis: {} profile {} ran in {} mode ({}); dependencies can be incomplete",
            degradation.language,
            degradation.profile_id,
            degradation.analysis_mode,
            if degradation.reasons.is_empty() {
                "no reason recorded".to_owned()
            } else {
                degradation.reasons.join(", ")
            }
        );
    }
}

/// `print_graph_page` that also reports the snapshot's degraded profiles as
/// `analysis_degradations` (Issue #579). Without degradations or partial
/// metadata the output is unchanged.
pub(crate) fn print_dependency_page<T: Serialize>(
    page: &InteractiveQueryPage<T>,
    json_output: bool,
    snapshot: &SnapshotReadRequest,
    max_bytes: usize,
    degradations: &[AnalysisDegradation],
    rollup: Option<&SymbolRollup>,
) -> Result<()> {
    let partial = partial_query_metadata(snapshot);
    if partial.is_none() && degradations.is_empty() && rollup.is_none() {
        return print_interactive_page(page, json_output);
    }
    let has_partial = partial.is_some();
    let mut value = serde_json::to_value(page)?;
    if let Some(partial) = partial {
        value["partial"] = partial;
    }
    if !degradations.is_empty() {
        value["analysis_degradations"] = serde_json::to_value(degradations)?;
    }
    if let Some(rollup) = rollup {
        value["symbol_rollup"] = serde_json::to_value(rollup)?;
    }
    // Include the metadata and the length field itself in the byte contract.
    loop {
        let encoded = canonical_json(&value);
        if encoded.len() > max_bytes {
            if rollup.is_some() {
                anyhow::bail!("symbol rollup exceeds the output budget");
            }
            if degradations.is_empty() {
                anyhow::bail!("partial analysis metadata exceeds the output budget");
            }
            anyhow::bail!("analysis metadata exceeds the output budget");
        }
        if value["serialized_output_bytes"].as_u64() == Some(encoded.len() as u64) {
            if json_output {
                println!("{encoded}");
                return Ok(());
            }
            break;
        }
        value["serialized_output_bytes"] = serde_json::json!(encoded.len());
    }
    // The text summary reports the bytes of the JSON document the same
    // options produce, metadata and symbol rollup included.
    if has_partial {
        println!(
            "partial analysis: {} (only analyzed dependencies are available)",
            snapshot.scan_id()
        );
    }
    print_analysis_degradation_notice(degradations);
    print_interactive_page_summary(page, value["serialized_output_bytes"].as_u64());
    Ok(())
}

/// `print_graph_structured` that also reports the snapshot's degraded
/// profiles (Issue #579). Without degradations the output is unchanged.
pub(crate) fn print_dependency_structured<T: Serialize>(
    command: &'static str,
    snapshot: &SnapshotReadRequest,
    data: &T,
    json_output: bool,
    degradations: &[AnalysisDegradation],
    rollup: Option<&SymbolRollup>,
) -> Result<()> {
    if degradations.is_empty() && rollup.is_none() {
        return print_graph_structured(command, snapshot, data, json_output);
    }
    if !json_output {
        print_analysis_degradation_notice(degradations);
        return print_graph_structured(command, snapshot, data, false);
    }
    let mut value = serde_json::json!({
        "schema_version": "1.0",
        "command": command,
        "scan_id": snapshot.scan_id(),
        "data": data,
    });
    if !degradations.is_empty() {
        value["analysis_degradations"] = serde_json::to_value(degradations)?;
    }
    if let Some(rollup) = rollup {
        value["symbol_rollup"] = serde_json::to_value(rollup)?;
    }
    if let Some(partial) = partial_query_metadata(snapshot) {
        value["partial"] = partial;
    }
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

pub(crate) fn print_graph_structured<T: Serialize>(
    command: &'static str,
    snapshot: &SnapshotReadRequest,
    data: &T,
    json_output: bool,
) -> Result<()> {
    let Some(partial) = partial_query_metadata(snapshot) else {
        return print_structured(command, snapshot.scan_id().to_owned(), data, json_output);
    };
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version":"1.0", "command":command, "scan_id":snapshot.scan_id(),
                "partial":partial, "data":data,
            }))?
        );
    } else {
        println!(
            "partial analysis: {} (only analyzed dependencies are available)",
            snapshot.scan_id()
        );
    }
    Ok(())
}

pub(crate) fn print_interactive_page<T: Serialize>(
    page: &InteractiveQueryPage<T>,
    json_output: bool,
) -> Result<()> {
    if json_output {
        println!("{}", canonical_json(&serde_json::to_value(page)?));
        return Ok(());
    }
    print_interactive_page_summary(page, None);
    Ok(())
}

/// The text header of a page. `output_bytes` replaces the page's own byte
/// count when the JSON document adds metadata to the page.
fn print_interactive_page_summary<T>(page: &InteractiveQueryPage<T>, output_bytes: Option<u64>) {
    println!(
        "{}: returned {}/{} items; complete={}; traversed={}; output_bytes={}",
        page.command,
        page.returned_items,
        page.total_items,
        page.complete,
        page.traversed_items,
        output_bytes.unwrap_or(page.serialized_output_bytes)
    );
    for (label, summary) in [
        ("status", &page.summary.by_status),
        ("phase", &page.summary.by_phase),
        ("profile", &page.summary.by_profile),
        ("kind", &page.summary.by_kind),
        ("reason", &page.summary.by_reason),
    ] {
        if summary.groups.is_empty() && summary.omitted_groups == 0 {
            continue;
        }
        let groups = summary
            .groups
            .iter()
            .map(|group| format!("{}={}", group.key, group.count))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "summary {label}: {groups}; omitted_groups={} omitted_items={}",
            summary.omitted_groups, summary.omitted_items
        );
    }
    for diagnostic in &page.diagnostics {
        println!(
            "diagnostic {}: {}; remediation={}",
            diagnostic.code, diagnostic.message, diagnostic.remediation
        );
    }
    if let Some(cursor) = &page.next_cursor {
        println!("next cursor: {cursor}");
    }
}

pub(crate) fn print_unresolved_items(items: &[UnresolvedResult]) {
    for unresolved in items {
        let effective_profile = unresolved
            .effective_profile_id
            .as_deref()
            .unwrap_or("unavailable");
        let observed_status = unresolved
            .correlation_status
            .as_deref()
            .unwrap_or("unavailable");
        let difference_reasons = if unresolved.observed_difference_reasons.is_empty() {
            "none".to_owned()
        } else {
            unresolved.observed_difference_reasons.join(",")
        };
        let site = &unresolved.site;
        let span = unresolved.evidence.first().map(|evidence| {
            format!(
                "{}:{}:{}-{}:{}",
                evidence.path,
                evidence.start_line,
                evidence.start_column,
                evidence.end_line,
                evidence.end_column
            )
        });
        println!(
            "{} {} at {} profile={} effective_profile={} observed={} differences={} condition={} span={} ({})",
            site.kind,
            site.specifier.as_deref().unwrap_or_default(),
            site.source,
            site.profile_id,
            effective_profile,
            observed_status,
            difference_reasons,
            render_condition(&site.condition),
            span.unwrap_or_else(|| "unknown".to_owned()),
            site.reason.as_deref().unwrap_or("no reason provided")
        );
    }
}

pub(crate) fn print_structured<T: Serialize>(
    command: &'static str,
    scan_id: String,
    data: &T,
    json_output: bool,
) -> Result<()> {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&CommandEnvelope {
                schema_version: "1.0",
                command,
                scan_id,
                data,
            })?
        );
    }
    Ok(())
}

pub(crate) fn print_snapshot_json<T: Serialize>(command: &'static str, data: &T) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&SnapshotCommandEnvelope {
            schema_version: "1.0",
            command,
            data,
        })?
    );
    Ok(())
}

pub(crate) fn display_list(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_owned()
    } else {
        values.join(",")
    }
}
