use crate::cli_args::{
    CycleLevelArg, CyclesArgs, DependentsArgs, DepsArgs, ImpactArgs, InteractiveOutputArgs,
    QueryArgs, UnresolvedArgs, WhyArgs,
};
use crate::error::QuerySnapshotUnavailable;
use crate::graph_render::{
    NodeLabels, print_human_changed_set_impact, print_human_impact, print_path_steps,
    print_query_plan, print_query_result, print_symbol_rollup, print_why_steps,
};
use crate::output::{
    dependency_page_budget, partial_page_budget, print_dependency_page,
    print_dependency_structured, print_graph_page, print_graph_structured, print_unresolved_items,
};
use crate::service::{
    canonical_directory, cli_snapshot_selector, graph_snapshot_request,
    repository_relative_cli_input, snapshot_read_service, store_path,
};
use anyhow::{Context, Result};
use depgraph_core::service::{
    BoundedQueryMode, BoundedQueryRequest, CyclesRequest, DependenciesRequest, DependencyDirection,
    DepgraphServiceError, ExplainPathRequest, ImpactRequest, SnapshotReadRequest,
    UnresolvedRequest,
};
use depgraph_core::{
    CancellationToken, ChangedSetImpactRequest, CycleLevel, DEFAULT_INTERACTIVE_QUERY_MAX_BYTES,
    DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS, DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL, GraphQueryFilter,
    ImpactFilters, InteractiveQueryPage, InteractiveQueryPageRequest, TraversalPageItem,
    paginate_interactive_query, traversal_summary, unresolved_summary,
    validate_interactive_query_bounds,
};
use std::path::PathBuf;

pub(crate) fn deps(args: DepsArgs, store: Option<PathBuf>, scan_id: Option<String>) -> Result<u8> {
    let DepsArgs {
        selector,
        transitive,
        max_traversal,
        edge_kind,
        structural_edges,
        rollup,
        phase,
        profile,
        session,
        environment,
        json,
        output,
    } = args;
    let filter = GraphQueryFilter::new(phase, profile, session, environment)?;
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let request = DependenciesRequest::try_new(
        selector,
        DependencyDirection::Outgoing,
        transitive,
        filter,
        if output.all {
            depgraph_core::MAX_INTERACTIVE_QUERY_TRAVERSAL
        } else {
            max_traversal.unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL)
        },
    )?
    .with_edge_kind_filter(edge_kind, structural_edges)?
    .with_rollup(rollup)?;
    let result = service.dependencies(&mut snapshot, &request, &CancellationToken::new())?;
    if output.all {
        print_dependency_structured(
            "deps",
            &snapshot,
            result.traversal(),
            json,
            result.analysis_degradations(),
            result.symbol_rollup(),
        )?;
        if !json {
            let traversal = result.traversal();
            print_path_steps(
                &traversal.steps,
                &NodeLabels::new(std::iter::once(&traversal.root).chain(&traversal.nodes)),
            );
        }
    } else {
        let page = interactive_dependencies_page(&result, "deps", &request, &output, &snapshot)?;
        print_dependency_page(
            &page,
            json,
            &snapshot,
            output
                .max_bytes
                .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_BYTES),
            result.analysis_degradations(),
            result.symbol_rollup(),
        )?;
        if !json {
            for item in &page.items {
                print_path_steps(
                    std::slice::from_ref(&item.step),
                    &NodeLabels::new([&item.source, &item.target]),
                );
            }
        }
    }
    if !json && let Some(rollup) = result.symbol_rollup() {
        print_symbol_rollup(rollup);
    }
    Ok(0)
}

pub(crate) fn dependents(
    args: DependentsArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let DependentsArgs {
        selector,
        transitive,
        max_traversal,
        edge_kind,
        structural_edges,
        rollup,
        phase,
        profile,
        session,
        environment,
        json,
        output,
    } = args;
    let filter = GraphQueryFilter::new(phase, profile, session, environment)?;
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let request = DependenciesRequest::try_new(
        selector,
        DependencyDirection::Incoming,
        transitive,
        filter,
        if output.all {
            depgraph_core::MAX_INTERACTIVE_QUERY_TRAVERSAL
        } else {
            max_traversal.unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL)
        },
    )?
    .with_edge_kind_filter(edge_kind, structural_edges)?
    .with_rollup(rollup)?;
    let result = service.dependencies(&mut snapshot, &request, &CancellationToken::new())?;
    if output.all {
        print_dependency_structured(
            "dependents",
            &snapshot,
            result.traversal(),
            json,
            result.analysis_degradations(),
            result.symbol_rollup(),
        )?;
        if !json {
            let traversal = result.traversal();
            print_path_steps(
                &traversal.steps,
                &NodeLabels::new(std::iter::once(&traversal.root).chain(&traversal.nodes)),
            );
        }
    } else {
        let page =
            interactive_dependencies_page(&result, "dependents", &request, &output, &snapshot)?;
        print_dependency_page(
            &page,
            json,
            &snapshot,
            output
                .max_bytes
                .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_BYTES),
            result.analysis_degradations(),
            result.symbol_rollup(),
        )?;
        if !json {
            for item in &page.items {
                print_path_steps(
                    std::slice::from_ref(&item.step),
                    &NodeLabels::new([&item.source, &item.target]),
                );
            }
        }
    }
    if !json && let Some(rollup) = result.symbol_rollup() {
        print_symbol_rollup(rollup);
    }
    Ok(0)
}

pub(crate) fn why(args: WhyArgs, store: Option<PathBuf>, scan_id: Option<String>) -> Result<u8> {
    let WhyArgs {
        from,
        to,
        max_traversal,
        phase,
        profile,
        session,
        environment,
        json,
    } = args;
    let filter = GraphQueryFilter::new(phase, profile, session, environment)?;
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let result = service.explain_path(
        &mut snapshot,
        &ExplainPathRequest::try_new(
            from,
            to,
            filter,
            max_traversal.unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL),
        )?,
        &CancellationToken::new(),
    )?;
    print_graph_structured("why", &snapshot, result.path(), json)?;
    if !json {
        if result.path().path_found {
            println!("{}", result.path().from.locator);
            print_why_steps(
                &result.path().steps,
                &NodeLabels::new([&result.path().from, &result.path().to]),
            );
        } else {
            println!(
                "no dependency path exists from {} to {}",
                result.path().from.locator,
                result.path().to.locator
            );
        }
    }
    Ok(0)
}

pub(crate) fn impact(
    args: ImpactArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let ImpactArgs {
        selector,
        changed,
        depth,
        profile,
        condition,
        phase,
        session,
        environment,
        max_nodes,
        max_edges,
        json,
    } = args;
    if selector.is_none() && changed.is_none() {
        anyhow::bail!(IMPACT_SELECTOR_REQUIRED);
    }
    let filters = ImpactFilters::new(depth, profile, condition, max_nodes, max_edges)?
        .with_runtime_filters(phase, session, environment)?;
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let Some(selector) = selector else {
        let changed = changed.context(IMPACT_SELECTOR_REQUIRED)?;
        let result = service.impact_changed_set(
            &mut snapshot,
            &ChangedSetImpactRequest::try_new(changed, filters)?,
            &CancellationToken::new(),
        )?;
        print_graph_structured("impact", &snapshot, result.impact(), json)?;
        if !json {
            print_human_changed_set_impact(result.impact());
        }
        return Ok(0);
    };
    let result = service.impact(
        &mut snapshot,
        &ImpactRequest::try_new(selector, changed, filters)?,
        &CancellationToken::new(),
    )?;
    print_graph_structured("impact", &snapshot, result.impact(), json)?;
    if !json {
        print_human_impact(result.impact());
    }
    Ok(0)
}

pub(crate) fn cycles(
    args: CyclesArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let CyclesArgs {
        level,
        max_traversal,
        json,
    } = args;
    let level = match level {
        CycleLevelArg::Package => CycleLevel::Package,
        CycleLevelArg::File => CycleLevel::File,
        CycleLevelArg::Symbol => CycleLevel::Symbol,
        CycleLevelArg::Type => CycleLevel::Type,
        CycleLevelArg::Route => CycleLevel::Route,
    };
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let result = service.cycles(
        &mut snapshot,
        &CyclesRequest::try_new(
            level,
            max_traversal.unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL),
        )?,
        &CancellationToken::new(),
    )?;
    print_graph_structured("cycles", &snapshot, &result.cycles(), json)?;
    if !json {
        if result.cycles().is_empty() {
            println!("no cycles");
        }
        let labels = NodeLabels::new(result.nodes());
        for cycle in result.cycles() {
            println!(
                "{}",
                cycle
                    .node_ids
                    .iter()
                    .map(|id| labels.display(id))
                    .collect::<Vec<_>>()
                    .join(" -> ")
            );
        }
    }
    Ok(0)
}

pub(crate) fn unresolved(
    args: UnresolvedArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let UnresolvedArgs {
        kind,
        max_traversal,
        json,
        output,
    } = args;
    let max_items = output
        .max_items
        .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS);
    let max_bytes = output
        .max_bytes
        .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_BYTES);
    if !output.all {
        validate_interactive_query_bounds(max_items, max_bytes, None)?;
    }
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let request = UnresolvedRequest::try_new(
        kind,
        max_traversal.unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL),
    )?;
    // A page returns at most --max-items sites, so only those count
    // against --max-traversal; --all returns every match.
    let request = if output.all {
        request
    } else {
        request.with_page_items(max_items)?
    };
    let result = service.unresolved(&mut snapshot, &request, &CancellationToken::new())?;
    if output.all {
        print_graph_structured("unresolved", &snapshot, &result.items(), json)?;
        if !json {
            print_unresolved_items(result.items());
        }
    } else {
        let snapshot_id = result.snapshot_id().as_str();
        let scan_id = result.scan_id();
        let context = serde_json::json!({
            "query":"unresolved",
            "kinds": request.kinds(),
            "max_traversal": request.max_traversal(),
        });
        let page = paginate_interactive_query(
            result.items(),
            unresolved_summary(result.items()),
            InteractiveQueryPageRequest {
                command: "unresolved",
                scan_id,
                snapshot_id,
                context: &context,
                cursor: output.cursor.as_deref(),
                max_items,
                max_bytes: partial_page_budget(&snapshot, max_bytes)?,
                traversal_complete: true,
                traversed_items: result.items().len().try_into().unwrap_or(u64::MAX),
                root: None,
                diagnostics: Vec::new(),
            },
        )?;
        print_graph_page(
            &page,
            json,
            &snapshot,
            output
                .max_bytes
                .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_BYTES),
        )?;
        if !json {
            print_unresolved_items(&page.items);
        }
    }
    Ok(0)
}

pub(crate) fn query(
    args: QueryArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let QueryArgs {
        query,
        file,
        explain,
        json,
    } = args;
    let repository_root = canonical_directory(std::env::current_dir()?)?;
    let store_path = store_path(store, &repository_root)?;
    let service = snapshot_read_service(&repository_root, &store_path)?;
    let query_file = file
        .map(|path| repository_relative_cli_input(&path))
        .transpose()?;
    let request = BoundedQueryRequest {
        query,
        query_file,
        snapshot: cli_snapshot_selector(scan_id),
        mode: if explain {
            BoundedQueryMode::Explain
        } else {
            BoundedQueryMode::Execute
        },
    };
    let found = match service.bounded_query(&request, &CancellationToken::new()) {
        Ok(found) => found,
        Err(DepgraphServiceError::NotFound) => return Err(QuerySnapshotUnavailable.into()),
        Err(error) => return Err(error.into()),
    };
    let plan = found.plan();
    if explain {
        print_query_plan(plan, json)?;
        return Ok(if plan.admitted { 0 } else { 1 });
    }
    let result = found
        .result()
        .ok_or_else(|| anyhow::anyhow!("bounded query execution result is unavailable"))?;
    print_query_result(found.projections(), result, json)?;
    Ok(0)
}

const IMPACT_SELECTOR_REQUIRED: &str =
    "impact requires a SELECTOR unless --changed <GIT_REF> is given";

#[allow(clippy::too_many_arguments)]
fn interactive_dependencies_page(
    execution: &depgraph_core::service::DependenciesResult,
    command: &'static str,
    request: &DependenciesRequest,
    output: &InteractiveOutputArgs,
    snapshot: &SnapshotReadRequest,
) -> Result<InteractiveQueryPage<TraversalPageItem>> {
    let max_items = output
        .max_items
        .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS);
    let max_bytes = output
        .max_bytes
        .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_BYTES);
    let max_traversal = request.max_traversal();
    validate_interactive_query_bounds(max_items, max_bytes, Some(max_traversal))?;
    let mut context = serde_json::json!({
        "selector": request.selector(),
        "transitive": request.transitive(),
        "reverse": request.direction().is_incoming(),
        "filter": request.filter(),
        "max_traversal": max_traversal,
    });
    // Following every edge kind keeps the legacy cursor binding; any other
    // selection binds the cursor to itself, and an allowlist alone decides
    // its binding (Issue #541).
    let edge_kind_filter = request.edge_kind_filter();
    if !edge_kind_filter.is_unrestricted() {
        context["edge_kinds"] = serde_json::json!(edge_kind_filter.edge_kinds());
        if edge_kind_filter.edge_kinds().is_empty() {
            context["structural_edges"] =
                serde_json::json!(edge_kind_filter.structural_edges().as_str());
        }
    }
    // The rollup takes part of the page budget, so it binds the cursor; without
    // it the cursor keeps its legacy binding (Issue #623).
    if let Some(rollup) = request.rollup() {
        context["rollup"] = serde_json::json!(rollup.as_str());
    }
    paginate_interactive_query(
        execution.items(),
        traversal_summary(execution.traversal()),
        InteractiveQueryPageRequest {
            command,
            scan_id: execution.scan_id(),
            snapshot_id: execution.snapshot_id().as_str(),
            context: &context,
            cursor: output.cursor.as_deref(),
            max_items,
            max_bytes: dependency_page_budget(
                snapshot,
                execution.analysis_degradations(),
                execution.symbol_rollup(),
                max_bytes,
            )?,
            traversal_complete: execution.complete(),
            traversed_items: execution.traversed_edges(),
            root: Some(&execution.traversal().root),
            diagnostics: execution.diagnostics().to_vec(),
        },
    )
}
