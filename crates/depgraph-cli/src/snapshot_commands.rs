use crate::cli_args::{DiffArgs, ExportArgs, ExportFormatArg, SnapshotCommands};
use crate::output::display_list;
use crate::output::print_snapshot_json;
use crate::service::{InvocationStore, canonical_directory, normalize_cli_repository_output};
use crate::snapshot_diff::{self, render_service_human_diff};
use anyhow::{Context, Result};
use depgraph_core::service::{
    CompletedSnapshotView, DepgraphServiceError, ExportFileRequest, GraphExportFormat,
    GraphExportRequest, MAX_GRAPH_EXPORT_EDGES, MAX_GRAPH_EXPORT_NODES, RepositoryOverwritePolicy,
    SnapshotDiffFilters, SnapshotDiffRequest, SnapshotLocator, SnapshotNameCreateRequest,
    SnapshotNameCreateSelector,
};
use depgraph_core::{CancellationToken, GraphQueryFilter};
use depgraph_store::CoverageRecord;
use serde::Serialize;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

pub(crate) fn snapshot(
    command: SnapshotCommands,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let root = std::env::current_dir()?;
    let store = InvocationStore::select(store, &root)?;
    match command {
        SnapshotCommands::Create { name, json } => {
            let service = store.store_write_service(&root)?;
            let request = if let Some(scan_id) = scan_id {
                SnapshotNameCreateRequest::for_scan(name, scan_id)
            } else {
                SnapshotNameCreateRequest::new(name, SnapshotLocator::Current)
            };
            let named = match service.snapshot_name_create(&request, &CancellationToken::new()) {
                Ok(named) => named,
                Err(DepgraphServiceError::Conflict) => {
                    return Err(anyhow::anyhow!(
                        "snapshot name {} already exists",
                        request.name()
                    ));
                }
                Err(DepgraphServiceError::InvalidInput) => {
                    return Err(anyhow::anyhow!(
                        "snapshot name {} is invalid",
                        request.name()
                    ));
                }
                Err(DepgraphServiceError::NotFound) => {
                    let message = match request.selector() {
                        SnapshotNameCreateSelector::CompletedForScan(scan_id) => {
                            format!("scan {scan_id} has no completed snapshot")
                        }
                        SnapshotNameCreateSelector::Completed(SnapshotLocator::Current) => {
                            "no current completed snapshot is available".to_owned()
                        }
                        SnapshotNameCreateSelector::Completed(selector) => {
                            format!("completed snapshot {selector:?} was not found")
                        }
                    };
                    return Err(anyhow::anyhow!(message));
                }
                Err(error) => return Err(error.into()),
            };
            let output = SnapshotCreatedOutput {
                name: named.name(),
                named_at: named.named_at(),
                snapshot: named.snapshot(),
            };
            if json {
                print_snapshot_json("snapshot.create", &output)?;
            } else {
                println!("created snapshot name: {}", output.name);
                println!("named at: {}", output.named_at);
                print_completed_snapshot_view(output.snapshot);
            }
        }
        SnapshotCommands::List { json } => {
            let service = store.read_service(&root)?;
            let output = service.list_completed_snapshots()?;
            if json {
                print_snapshot_json("snapshot.list", &output)?;
            } else if output.is_empty() {
                println!("no named snapshots");
            } else {
                for item in &output {
                    println!(
                        "{} {} status={} revision={} profiles={} named_at={}",
                        item.name(),
                        item.snapshot().id(),
                        item.snapshot().status(),
                        display_revision(item.snapshot().source_revision()),
                        display_list(item.snapshot().profile_ids()),
                        item.named_at(),
                    );
                    println!("    {}", coverage_summary(item.snapshot().coverage()));
                }
            }
        }
        SnapshotCommands::Show { selector, json } => {
            let service = store.read_service(&root)?;
            let selector = SnapshotLocator::parse(&selector)?;
            let output = service.show_completed_snapshot(&selector)?;
            if json {
                print_snapshot_json("snapshot.show", &output)?;
            } else {
                print_completed_snapshot_view(&output);
            }
        }
    }
    Ok(0)
}

pub(crate) fn diff(args: DiffArgs, store: Option<PathBuf>) -> Result<u8> {
    let DiffArgs {
        from,
        to,
        json,
        kind,
        profile,
        phase,
        status,
    } = args;
    let filters = snapshot_diff::DiffFilters::new(kind, profile, phase, status)?;
    let filters =
        SnapshotDiffFilters::try_new(filters.kind, filters.profile, filters.phase, filters.status)?;
    let root = std::env::current_dir()?;
    let store = InvocationStore::select(store, &root)?;
    let service = store.read_service(&root)?;
    let request = SnapshotDiffRequest::new(
        SnapshotLocator::parse(&from)?,
        SnapshotLocator::parse(&to)?,
        filters,
    );
    let diff = service
        .snapshot_diff(&request, &CancellationToken::new())
        .context("snapshot selector resolution failed")?;
    if json {
        print_snapshot_json("diff", &diff)?;
    } else {
        print!("{}", render_service_human_diff(&diff));
    }
    Ok(0)
}

pub(crate) fn export(
    args: ExportArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let ExportArgs {
        format,
        output,
        phase,
        profile,
        session,
        environment,
        max_nodes,
        max_edges,
    } = args;
    let filter = GraphQueryFilter::new(phase, profile, session, environment)?;
    let format = match format {
        ExportFormatArg::Json => GraphExportFormat::Json,
        ExportFormatArg::Dot => GraphExportFormat::Dot,
        ExportFormatArg::Mermaid => GraphExportFormat::Mermaid,
        ExportFormatArg::Graphml => GraphExportFormat::Graphml,
    };
    let root = canonical_directory(std::env::current_dir()?)?;
    let store = InvocationStore::select(store, &root)?;
    let service = if output.is_some() {
        store.repository_write_service(&root)?
    } else {
        store.read_service(&root)?
    };
    let locator = match scan_id.as_deref() {
        Some(selector) if selector.starts_with("attempt:") => SnapshotLocator::parse(selector)?,
        Some(scan_id) => {
            let pinned =
                service.start_snapshot_request_for_scan(scan_id, &CancellationToken::new())?;
            SnapshotLocator::StableId(pinned.snapshot_id().as_str().to_owned())
        }
        None => SnapshotLocator::Current,
    };
    let request = GraphExportRequest::try_new_local(
        locator,
        format,
        None,
        filter,
        max_nodes.unwrap_or(MAX_GRAPH_EXPORT_NODES),
        max_edges.unwrap_or(MAX_GRAPH_EXPORT_EDGES),
    )?;
    if let Some(output) = output.as_ref() {
        let output_path = normalize_cli_repository_output(&root, output)?;
        service.export_file(
            &ExportFileRequest::raw_compatible(
                request,
                output_path,
                RepositoryOverwritePolicy::Overwrite,
            ),
            &CancellationToken::new(),
        )?;
        if format == GraphExportFormat::Mermaid {
            let graph = BufReader::new(File::open(root.join(output))?);
            warn_above_mermaid_limits(graph)?;
        }
    } else {
        let rendered = service.graph_export(&request, &CancellationToken::new())?;
        print!("{}", rendered.content);
        if format == GraphExportFormat::Mermaid {
            warn_above_mermaid_limits(rendered.content.as_bytes())?;
        }
    }
    Ok(0)
}

/// The defaults of `maxTextSize` and `maxEdges` in Mermaid. A graph cannot change
/// them. Only the page or the app that renders it can.
const MERMAID_MAX_TEXT_SIZE: usize = 50_000;
const MERMAID_MAX_EDGES: usize = 500;

fn warn_above_mermaid_limits(graph: impl BufRead) -> Result<()> {
    if let Some(warning) = mermaid_limit_warning(graph)? {
        eprintln!("{warning}");
    }
    Ok(())
}

fn mermaid_limit_warning(graph: impl BufRead) -> Result<Option<String>> {
    let (characters, edges) = mermaid_size(graph)?;
    let is_above = characters > MERMAID_MAX_TEXT_SIZE || edges > MERMAID_MAX_EDGES;
    Ok(is_above.then(|| {
        format!(
            "warning: Mermaid renders at most {MERMAID_MAX_TEXT_SIZE} characters and {MERMAID_MAX_EDGES} edges by default, and this graph has {characters} characters and {edges} edges\n\
             hint: narrow the graph with --phase, --profile, --session or --environment, or use --format dot or graphml, which have no such limit"
        )
    }))
}

/// The length of the text as JavaScript counts it, and the number of edges.
fn mermaid_size(mut graph: impl BufRead) -> Result<(usize, usize)> {
    let (mut characters, mut edges) = (0, 0);
    let mut line = String::new();
    while graph.read_line(&mut line)? > 0 {
        characters += line.encode_utf16().count();
        edges += usize::from(line.starts_with("  n") && line.contains(" -->|"));
        line.clear();
    }
    Ok((characters, edges))
}

#[derive(Serialize)]
struct SnapshotCreatedOutput<'a> {
    name: &'a str,
    named_at: &'a str,
    snapshot: &'a CompletedSnapshotView,
}

fn print_completed_snapshot_view(snapshot: &CompletedSnapshotView) {
    println!("snapshot: {}", snapshot.id());
    println!("names: {}", display_list(snapshot.names()));
    println!("status: {}", snapshot.status());
    println!(
        "source: {} {}",
        snapshot.source_kind(),
        snapshot.source_attempt_id()
    );
    println!("scan: {}", snapshot.scan_id());
    if let Some(build_attempt_id) = snapshot.build_attempt_id() {
        println!("build attempt: {build_attempt_id}");
    }
    if let Some(runtime_import_id) = snapshot.runtime_import_id() {
        println!("runtime import: {runtime_import_id}");
    }
    if !snapshot.runtime_session_ids().is_empty() {
        println!(
            "runtime sessions: {}",
            display_list(snapshot.runtime_session_ids())
        );
    }
    println!(
        "parent: {}",
        snapshot.parent_snapshot_id().unwrap_or("none")
    );
    println!("revision: {}", display_revision(snapshot.source_revision()));
    println!("profiles: {}", display_list(snapshot.profile_ids()));
    println!("created at: {}", snapshot.created_at());
    println!("{}", coverage_summary(snapshot.coverage()));
}

fn display_revision(revision: Option<&str>) -> &str {
    revision.unwrap_or("unknown")
}

fn coverage_summary(coverage: &CoverageRecord) -> String {
    format!(
        "coverage: {}/{} files analyzed ({} skipped), {} sites ({} resolved, {} candidates, {} external, {} unresolved), {} unsupported syntax observations across analysis stages; completeness={}; reasons={}; project_code_executed={}",
        coverage.files_analyzed,
        coverage.files_discovered,
        coverage.files_skipped,
        coverage.dependency_sites,
        coverage.resolved,
        coverage.candidates,
        coverage.external,
        coverage.unresolved,
        coverage.unsupported_syntax,
        display_list(&coverage.completeness),
        display_list(&coverage.reasons),
        coverage.project_code_executed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graph_above_a_mermaid_limit_gets_a_warning() -> Result<()> {
        let graph = |edges: usize, label: &str| {
            let header = "flowchart LR\n  n0[\"a\\n(file)\"]\n  %% p1 = web\n";
            let edge = format!("  n0 -->|\"{label}\"| n0\n");
            format!("{header}{}", edge.repeat(edges))
        };
        assert_eq!(
            mermaid_limit_warning(graph(500, "imports").as_bytes())?,
            None
        );
        let many_edges = mermaid_limit_warning(graph(501, "imports").as_bytes())?
            .expect("501 edges are above the limit");
        assert!(
            many_edges.contains(" and 501 edges\nhint: "),
            "{many_edges}"
        );
        let long = "あ".repeat(50_000);
        let long = mermaid_limit_warning(graph(1, &long).as_bytes())?
            .expect("the label alone reaches the limit");
        let characters = graph(1, "").len() + 50_000;
        assert!(
            long.contains(&format!(" {characters} characters and 1 edges")),
            "{long}"
        );
        Ok(())
    }
}
