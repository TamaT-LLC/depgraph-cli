use crate::cli_args::{
    AffectedTestsArgs, CycleLevelArg, CyclesArgs, DeletedImpactArgs, DependentsArgs, DepsArgs,
    ImpactArgs, ImpactFilterArgs, ImpactFormat, ImpactInput, InteractiveOutputArgs, QueryArgs,
    UnresolvedArgs, WhyArgs,
};
use crate::error::QuerySnapshotUnavailable;
use crate::graph_render::{
    NodeLabels, print_affected_tests, print_deleted_impact, print_impact, print_path_steps,
    print_query_plan, print_query_result, print_symbol_rollup, print_why_steps,
};
use crate::output::{
    dependency_page_budget, partial_page_budget, print_dependency_page,
    print_dependency_structured, print_graph_page, print_graph_structured, print_unresolved_items,
};
use crate::service::{
    InvocationStore, canonical_directory, cli_snapshot_selector, graph_snapshot_request,
    repository_relative_cli_input,
};
use anyhow::{Context, Result};
use depgraph_core::service::{
    BoundedQueryMode, BoundedQueryRequest, CyclesRequest, DependenciesRequest, DependencyDirection,
    DepgraphService, DepgraphServiceError, ExplainPathRequest, ImpactRequest, SnapshotLocator,
    SnapshotReadRequest, UnresolvedRequest,
};
use depgraph_core::{
    CancellationToken, ChangedSetImpactRequest, CycleLevel, DEFAULT_INTERACTIVE_QUERY_MAX_BYTES,
    DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS, DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL,
    DepgraphResourceLimit, GraphQueryFilter, ImpactFilters, InteractiveQueryPage,
    InteractiveQueryPageRequest, TraversalPageItem, deleted_paths, interactive_query_offset,
    paginate_interactive_query, paginate_interactive_query_window, read_git_changed_set,
    traversal_summary, validate_interactive_query_bounds,
};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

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

const MAX_PATH_INPUT_BYTES: u64 = 16 * 1024 * 1024;

fn read_paths(path: &Path) -> Result<String> {
    let reader: Box<dyn Read> = if path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(
            std::fs::File::open(path)
                .map_err(|_| DepgraphServiceError::InvalidInput)
                .context("cannot open --paths-from file")?,
        )
    };
    let mut bytes = Vec::new();
    reader
        .take(MAX_PATH_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read --paths-from input")?;
    if bytes.len() as u64 > MAX_PATH_INPUT_BYTES {
        return Err(DepgraphServiceError::resource_limit(
            DepgraphResourceLimit::InputBytes,
            MAX_PATH_INPUT_BYTES,
            None,
        ))
        .context("--paths-from exceeds 16 MiB");
    }
    String::from_utf8(bytes)
        .map_err(|_| DepgraphServiceError::InvalidInput)
        .context("--paths-from requires UTF-8")
}

fn path_lines(input: &str) -> impl Iterator<Item = &str> {
    input.lines().filter(|line| !line.is_empty())
}

impl ImpactFilterArgs {
    fn into_filters(self) -> Result<ImpactFilters> {
        ImpactFilters::new(
            self.depth,
            self.profile,
            self.condition,
            self.max_nodes,
            self.max_edges,
        )?
        .with_runtime_filters(self.phase, self.session, self.environment)?
        .with_edge_kind_filters(self.edge_kind, self.exclude_edge_kind)
    }
}

enum ImpactSource {
    Selector(ImpactRequest),
    Changed(ChangedSetImpactRequest),
    Paths(String, ImpactFilters),
}

impl ImpactInput {
    fn source(self, command: &str) -> Result<ImpactSource> {
        let filters = self.filters.into_filters()?;
        if let Some(path) = self.paths_from {
            Ok(ImpactSource::Paths(read_paths(&path)?, filters))
        } else if let Some(selector) = self.selector {
            Ok(ImpactSource::Selector(ImpactRequest::try_new(
                selector,
                self.changed,
                filters,
            )?))
        } else if let Some(changed) = self.changed {
            Ok(ImpactSource::Changed(ChangedSetImpactRequest::try_new(
                changed, filters,
            )?))
        } else {
            anyhow::bail!(
                "{command} requires a SELECTOR unless --changed <GIT_REF> is given or --paths-from <FILE> is used"
            )
        }
    }
}

pub(crate) fn impact(
    args: ImpactArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let source = args.input.source("impact")?;
    let format = args.format.unwrap_or(if args.json {
        ImpactFormat::Json
    } else {
        ImpactFormat::Text
    });
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let cancellation = CancellationToken::new();
    let result = match source {
        ImpactSource::Selector(request) => {
            let result = service.impact(
                &mut snapshot,
                &request.with_allow_partial(args.allow_partial),
                &cancellation,
            )?;
            print_impact(&snapshot, result.impact().into(), format)?;
            return Ok(0);
        }
        ImpactSource::Changed(request) => service.impact_changed_set(
            &mut snapshot,
            &request.with_allow_partial(args.allow_partial),
            &cancellation,
        )?,
        ImpactSource::Paths(input, filters) => service.impact_paths_set_with_options(
            &mut snapshot,
            path_lines(&input),
            &filters,
            args.allow_partial,
            &cancellation,
        )?,
    };
    print_impact(&snapshot, result.impact().into(), format)?;
    Ok(0)
}

pub(crate) fn affected_tests(
    args: AffectedTestsArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let source = args.input.source("affected-tests")?;
    let (service, mut snapshot) = graph_snapshot_request(store, scan_id.as_deref())?;
    let cancellation = CancellationToken::new();
    let result = match source {
        ImpactSource::Selector(request) => {
            service.affected_tests(&mut snapshot, &request, &cancellation)?
        }
        ImpactSource::Changed(request) => {
            service.affected_tests_changed_set(&mut snapshot, &request, &cancellation)?
        }
        ImpactSource::Paths(input, filters) => service.affected_tests_paths_set(
            &mut snapshot,
            path_lines(&input),
            &filters,
            &cancellation,
        )?,
    };
    print_graph_structured("affected-tests", &snapshot, &result, args.json)?;
    if !args.json {
        print_affected_tests(&result)?;
    }
    Ok(0)
}

fn completed_snapshot(
    service: &DepgraphService,
    id: &str,
    cancellation: &CancellationToken,
) -> Result<SnapshotReadRequest> {
    let locator = if let Some(name) = id.strip_prefix("name:") {
        let locator = SnapshotLocator::parse(name)?;
        if !matches!(locator, SnapshotLocator::Name(_)) {
            return Err(DepgraphServiceError::InvalidInput.into());
        }
        locator
    } else if id.starts_with("snapshot:") || id == "current" {
        SnapshotLocator::parse(id)?
    } else {
        return Ok(service.start_snapshot_request_for_scan(id, cancellation)?);
    };
    Ok(service.start_snapshot_request_at_cancellable(&locator, cancellation)?)
}

pub(crate) fn deleted_impact(args: DeletedImpactArgs, store: Option<PathBuf>) -> Result<u8> {
    let filters = args.filters.into_filters()?;
    let root = canonical_directory(std::env::current_dir()?)?;
    let service = InvocationStore::select(store, &root)?.read_service(&root)?;
    let cancellation = CancellationToken::new();
    let mut base = completed_snapshot(&service, &args.base_scan_id, &cancellation)?;
    let result = if let Some(id) = args.target_scan_id {
        let mut target = completed_snapshot(&service, &id, &cancellation)?;
        service.deleted_code_impact_between(&mut base, &mut target, &filters, &cancellation)?
    } else if let Some(path) = args.paths_from {
        let input = read_paths(&path)?;
        service.deleted_code_impact(&mut base, path_lines(&input), &filters, &cancellation)?
    } else {
        let git_ref = args.changed.context("missing deletion selector")?;
        let changes = read_git_changed_set(&root, &git_ref)?;
        service.deleted_code_impact(&mut base, deleted_paths(&changes), &filters, &cancellation)?
    };
    print_graph_structured("deleted-impact", &base, &result, args.json)?;
    if !args.json {
        print_deleted_impact(&result);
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
    if output.all {
        let result = service.unresolved(&mut snapshot, &request, &CancellationToken::new())?;
        print_graph_structured("unresolved", &snapshot, &result.items(), json)?;
        if !json {
            print_unresolved_items(result.items());
        }
    } else {
        // A page returns at most --max-items sites, so only those count
        // against --max-traversal; --all returns every match.
        let request = request.with_page_items(max_items)?;
        let command = "unresolved";
        let cursor = output.cursor.as_deref();
        let context = serde_json::json!({
            "query": command,
            "kinds": request.kinds(),
            "max_traversal": request.max_traversal(),
        });
        let result = service.unresolved_page(
            &mut snapshot,
            &request,
            interactive_query_offset(cursor),
            &CancellationToken::new(),
        )?;
        let page = paginate_interactive_query_window(
            result.window(),
            result.summary().clone(),
            InteractiveQueryPageRequest {
                command,
                scan_id: result.scan_id(),
                snapshot_id: result.snapshot_id().as_str(),
                context: &context,
                cursor,
                max_items,
                max_bytes: partial_page_budget(&snapshot, max_bytes)?,
                traversal_complete: true,
                traversed_items: result.summary().total_items,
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
    let service =
        InvocationStore::select(store, &repository_root)?.read_service(&repository_root)?;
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
