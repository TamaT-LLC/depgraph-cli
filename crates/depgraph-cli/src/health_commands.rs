use crate::cli_args::{
    AuditArgs, AuditFormat, CleanupArgs, HealthArgs, HealthNested, HotspotsArgs,
    InteractiveOutputArgs, PolicyArgs, PolicyFormat, RuntimeCommands,
};
use crate::health_render;
use crate::output::{
    partial_page_budget, print_graph_page, print_graph_structured, print_interactive_page,
    print_snapshot_json, print_structured,
};
use crate::service::{
    InvocationStore, canonical_directory, cli_snapshot_selector, health_snapshot_request,
    repository_relative_cli_input,
};
use anyhow::{Context, Result};
use depgraph_agent_contract::AgentRuntimeOutcome;
use depgraph_core::report::{
    render_health_sarif, render_policy_html, render_policy_markdown, render_policy_sarif,
};
use depgraph_core::service::{
    DepgraphServiceError, HealthAuditRequest, HealthFindingGetRequest, HealthFindingsRequest,
    HealthHotspotsRequest, HealthSummaryRequest, MAX_HEALTH_FINDINGS, PolicyEvaluateRequest,
    RuntimeValidateRequest, ServicePolicyResult, SnapshotLocator, SnapshotReadRequest,
};
use depgraph_core::{
    AppliedPolicySuppression, CancellationToken, DEFAULT_INTERACTIVE_QUERY_MAX_BYTES,
    DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS, FindingKind, HealthFinding, HotspotWeights,
    InteractiveQueryPageRequest, InteractiveQuerySummary, InteractiveQueryWindow,
    POLICY_RESULT_SCHEMA_VERSION, PolicyAnnotation, PolicyResult, PolicyUnevaluatedReference,
    PolicyViolation, interactive_query_offset, paginate_interactive_query_window,
    render_github_annotations, validate_interactive_query_bounds,
};
use std::path::PathBuf;

pub(crate) fn runtime(
    command: RuntimeCommands,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    match command {
        RuntimeCommands::Validate { trace, file, json } => {
            let repository_root = canonical_directory(std::env::current_dir()?)?;
            let service =
                InvocationStore::select(store, &repository_root)?.read_service(&repository_root)?;
            let request = RuntimeValidateRequest {
                trace,
                trace_file: file
                    .map(|path| repository_relative_cli_input(&path))
                    .transpose()?,
                snapshot: cli_snapshot_selector(scan_id),
            };
            let found = service.runtime_validate(&request, &CancellationToken::new())?;
            let result = found.trace();
            print_structured("runtime.validate", found.scan_id().to_owned(), result, json)?;
            if !json {
                println!("runtime trace: valid");
                println!("schema: {}", result.schema_version);
                println!("session: {}", result.session.id);
                println!(
                    "profile: {}",
                    result
                        .profile_match
                        .parent_profile_id
                        .as_deref()
                        .unwrap_or("unresolved")
                );
                println!(
                    "events: {} ({} resolved, {} external, {} unresolved)",
                    result.summary.events,
                    result.summary.resolved_targets,
                    result.summary.external_targets,
                    result.summary.unresolved_targets
                );
                println!("redacted values: {}", result.summary.redacted_values);
            }
            Ok(0)
        }
        RuntimeCommands::Import {
            trace_file,
            trace,
            json,
        } => {
            let root = canonical_directory(std::env::current_dir()?)?;
            let service = InvocationStore::select(store, &root)?.store_write_service(&root)?;
            let request = RuntimeValidateRequest {
                trace,
                trace_file: trace_file
                    .map(|path| repository_relative_cli_input(&path))
                    .transpose()?,
                snapshot: cli_snapshot_selector(scan_id),
            };
            let imported = service.runtime_import(&request, &CancellationToken::new())?;
            let result = AgentRuntimeOutcome::try_from(&imported)
                .map_err(|_| anyhow::anyhow!("runtime import result is invalid"))?;
            print_structured(
                "runtime.import",
                imported.scan_id().to_owned(),
                &result,
                json,
            )?;
            if !json {
                println!("runtime session: {}", result.session_id().as_str());
                println!("snapshot: {}", result.snapshot_id().as_str());
                println!(
                    "status: {}",
                    match result.status() {
                        depgraph_agent_contract::AgentRuntimeStatus::Completed => "completed",
                        depgraph_agent_contract::AgentRuntimeStatus::Partial => "partial",
                    }
                );
                println!("deduplicated: {}", result.deduplicated());
            }
            Ok(0)
        }
    }
}

// レポートが参照する違反、評価できなかった参照、集計だけを移す。サービスが返さない条件や
// 抑制理由を設定から再取得せず、この値は JSON 出力や再評価には使わない。
fn policy_report_input(result: ServicePolicyResult) -> PolicyResult {
    let violations = result
        .violations
        .into_iter()
        .map(|v| PolicyViolation {
            id: v.id,
            rule_id: v.rule_id,
            severity: v.severity,
            message: v.message,
            source: v.source,
            target: v.target,
            dependency_path: v.dependency_path,
            profile_id: v.profile_id,
            condition: Default::default(),
            evidence: v.evidence,
            change_id: v.change_id,
            suppression: v.suppression.map(|s| AppliedPolicySuppression {
                reason: format!("理由は取得不可（抑制 ID {}）", s.id),
                id: s.id,
            }),
        })
        .collect();
    PolicyResult {
        schema_version: POLICY_RESULT_SCHEMA_VERSION.to_owned(),
        snapshot_id: result.snapshot_id,
        api_changes: Vec::new(),
        violations,
        unevaluated_references: result.unevaluated_references,
        unevaluated_references_incomplete: result.unevaluated_references_incomplete,
        summary: result.summary,
        exit_code: result.exit_code,
    }
}

pub(crate) fn policy(args: PolicyArgs, store: Option<PathBuf>) -> Result<u8> {
    let PolicyArgs {
        from,
        to,
        json,
        github_annotations,
        fail_on,
        format,
    } = args;
    let root = canonical_directory(std::env::current_dir()?)?;
    let service = InvocationStore::select(store, &root)?.read_service(&root)?;
    let format = format.unwrap_or(if json {
        PolicyFormat::Json
    } else {
        PolicyFormat::Text
    });
    let mut request =
        PolicyEvaluateRequest::new(SnapshotLocator::parse(&from)?, SnapshotLocator::parse(&to)?);
    if !github_annotations && !matches!(format, PolicyFormat::Sarif) {
        request = request.with_unevaluated_references();
    }
    let mut output = service
        .policy_evaluate(&request, &CancellationToken::new())
        .context("snapshot selector resolution failed")?;
    // サービスは PolicyResult の集計をそのまま返す。gate_passed の委譲先を
    // 使い、既存の JSON と注釈のために違反を再構築する必要をなくす。
    if let Some(threshold) = fail_on {
        output.result.exit_code = u8::from(!output.result.summary.gate_passed(threshold));
    }
    let exit_code = output.result.exit_code;
    let result = &output.result;
    if github_annotations {
        let annotations = output
            .annotations
            .iter()
            .map(|annotation| PolicyAnnotation {
                violation_id: annotation.violation_id.clone(),
                rule_id: annotation.rule_id.clone(),
                level: annotation.level,
                path: annotation.path.clone(),
                start_line: annotation.start_line,
                start_column: annotation.start_column,
                end_line: annotation.end_line,
                end_column: annotation.end_column,
                title: annotation.title.clone(),
                message: annotation.message.clone(),
            })
            .collect::<Vec<_>>();
        print!("{}", render_github_annotations(&annotations));
    } else {
        match format {
            PolicyFormat::Json => print_snapshot_json("policy", &output)?,
            PolicyFormat::Sarif => println!(
                "{}",
                render_policy_sarif(&policy_report_input(output.result))
            ),
            PolicyFormat::Html => print!(
                "{}",
                render_policy_html(&policy_report_input(output.result))
            ),
            PolicyFormat::Markdown => print!(
                "{}",
                render_policy_markdown(&policy_report_input(output.result))
            ),
            PolicyFormat::Text => print_policy_text(result)?,
        }
    }
    Ok(exit_code)
}

/// Shared by `scan` and `policy`: a rule without violations is not proven clean
/// for these references.
pub(crate) fn print_unevaluated_references(
    references: &[PolicyUnevaluatedReference],
    incomplete: bool,
) {
    if references.is_empty() && !incomplete {
        return;
    }
    println!("policy unevaluated references: {}", references.len());
    for reference in references {
        // Unlike locators, the reason, specifier, and paths can hold control
        // characters from scanned manifests, so they are escaped.
        let missing = if reference.missing_paths.is_empty() {
            String::new()
        } else {
            let (paths, more) = reference.leading_missing_paths();
            let more = if more == 0 {
                String::new()
            } else {
                format!(" and {more} more")
            };
            format!("; missing {paths:?}{more}")
        };
        let position = reference.evidence.first().map_or_else(String::new, |span| {
            format!(":{}:{}", span.start_line, span.start_column)
        });
        println!(
            "policy {} [unevaluated] {}: {}{position} -> {} ({:?}{missing})",
            reference.rule_id,
            reference.reason.escape_debug(),
            reference.source.locator,
            reference.target_package.locator,
            reference.specifier,
        );
    }
    if incomplete {
        println!("policy unevaluated references: the list may lack references or paths");
    }
}

fn print_policy_text(result: &ServicePolicyResult) -> Result<()> {
    println!(
        "policy: {} API changes, {} errors, {} warnings, {} suppressed",
        result.api_changes.len(),
        result.summary.errors,
        result.summary.warnings,
        result.summary.suppressed
    );
    for change in &result.api_changes {
        let entity = change
            .after
            .as_ref()
            .or(change.before.as_ref())
            .context("public API change has no entity")?;
        println!(
            "API {:?} [{}] {}",
            change.kind,
            if change.breaking {
                "breaking"
            } else {
                "compatible"
            },
            entity.locator
        );
    }
    for violation in &result.violations {
        let state = violation
            .suppression
            .as_ref()
            .map_or("active", |_| "suppressed");
        println!(
            "policy {} [{}] {}: {} -> {}",
            violation.rule_id,
            state,
            violation.message,
            violation.source.locator,
            violation.target.locator
        );
    }
    print_unevaluated_references(
        &result.unevaluated_references,
        result.unevaluated_references_incomplete,
    );
    Ok(())
}

pub(crate) fn health(
    args: HealthArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let HealthArgs {
        command,
        json,
        kind,
        allow_partial,
    } = args;
    match command {
        None => {
            let kinds = if kind.is_empty() {
                None
            } else {
                Some(
                    health_render::parse_snapshot_kinds(&kind)
                        .map_err(|_| DepgraphServiceError::InvalidInput)?,
                )
            };
            let (service, mut snapshot) = health_snapshot_request(store, scan_id.as_deref())?;
            let result = service.health_summary(
                &mut snapshot,
                &HealthSummaryRequest::try_new(kinds)?.with_allow_partial(allow_partial),
                &CancellationToken::new(),
            )?;
            print_graph_structured(
                "health",
                &snapshot,
                &health_render::CliHealthSummaryView {
                    snapshot_id: result.snapshot_id().as_str(),
                    scan_id: result.scan_id(),
                    collection_digest: result.collection_digest(),
                    counts_by_kind: result.counts_by_kind(),
                    counts_by_confidence: result.counts_by_confidence(),
                    coverage: result.coverage(),
                    partial_ranges: result.partial(),
                    execution: result.diagnostics(),
                },
                json,
            )?;
            if !json {
                health_render::print_health_summary_human(&result);
            }
            Ok(0)
        }
        Some(HealthNested::Audit(mut args)) => {
            if !kind.is_empty() || allow_partial || (json && args.format.is_some()) {
                return Err(DepgraphServiceError::InvalidInput.into());
            }
            args.json |= json;
            audit(args, store, scan_id)
        }
        Some(HealthNested::List {
            kind,
            severity,
            confidence,
            baseline,
            min_severity,
            min_confidence,
            allow_partial,
            json,
            output,
        }) => run_health_findings(
            store,
            scan_id.as_deref(),
            &kind,
            &severity,
            &confidence,
            baseline.as_deref(),
            min_severity.as_deref(),
            min_confidence.as_deref(),
            allow_partial,
            json,
            &output,
        ),
        Some(HealthNested::Show { finding_id, json }) => {
            let (service, mut snapshot) = health_snapshot_request(store, scan_id.as_deref())?;
            let result = service.health_finding_get(
                &mut snapshot,
                &HealthFindingGetRequest::try_new(finding_id)?,
                &CancellationToken::new(),
            )?;
            print_graph_structured("health.show", &snapshot, &result.finding, json)?;
            if !json {
                health_render::print_findings_human(std::slice::from_ref(&result.finding));
            }
            Ok(0)
        }
    }
}

pub(crate) fn cleanup(
    args: CleanupArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let CleanupArgs {
        kind,
        severity,
        confidence,
        baseline,
        min_severity,
        min_confidence,
        allow_partial,
        json,
        output,
    } = args;
    run_health_findings(
        store,
        scan_id.as_deref(),
        &kind,
        &severity,
        &confidence,
        baseline.as_deref(),
        min_severity.as_deref(),
        min_confidence.as_deref(),
        allow_partial,
        json,
        &output,
    )
}

pub(crate) fn audit(
    args: AuditArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let AuditArgs {
        changed,
        base_snapshot,
        json,
        format,
        output,
    } = args;
    let json = json || matches!(format, Some(AuditFormat::Json));
    let sarif = matches!(format, Some(AuditFormat::Sarif));
    if sarif
        && (output.max_items.is_some() || output.max_bytes.is_some() || output.cursor.is_some())
    {
        anyhow::bail!("--format sarif cannot be combined with pagination options");
    }
    let (service, mut snapshot) = health_snapshot_request(store, scan_id.as_deref())?;
    let scope = service.start_health_audit_scope(
        &mut snapshot,
        &HealthAuditRequest::try_new(changed, base_snapshot)?,
        &CancellationToken::new(),
    )?;
    let result = service.health_audit(&scope, &CancellationToken::new())?;
    if sarif {
        println!("{}", render_health_sarif(&result));
        return Ok(0);
    }
    let after_scan_id = scope.after().scan_id();
    if output.all {
        print_structured(
            "audit",
            after_scan_id.to_owned(),
            &health_render::CliHealthAuditView {
                after_snapshot_id: result.after_snapshot_id().as_str(),
                before_snapshot_id: result.before_snapshot_id().map(|id| id.as_str()),
                changed_oid: result.changed_oid(),
                collection_digest: result.collection_digest(),
                findings: result.findings(),
            },
            json,
        )?;
        if !json {
            health_render::print_findings_human(result.findings());
        }
    } else {
        print_health_finding_page(
            "audit",
            after_scan_id,
            result.after_snapshot_id().as_str(),
            InteractiveQueryWindow::whole(result.findings()),
            summary_of(result.findings()),
            &serde_json::json!({
                "after_snapshot_id": result.after_snapshot_id().as_str(),
                "before_snapshot_id": result.before_snapshot_id().map(|id| id.as_str()),
                "changed_oid": result.changed_oid(),
                "collection_digest": result.collection_digest(),
            }),
            &output,
            json,
            None,
        )?;
    }
    Ok(0)
}

pub(crate) fn hotspots(
    args: HotspotsArgs,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    let HotspotsArgs {
        churn_commit_limit,
        churn_path,
        path_prefix,
        node_kind,
        weight_fan_in,
        weight_fan_out,
        weight_reverse_impact,
        weight_git_churn,
        weight_runtime,
        json,
        output,
    } = args;
    let weights = HotspotWeights::try_new(
        weight_fan_in,
        weight_fan_out,
        weight_reverse_impact,
        weight_git_churn,
        weight_runtime,
    )
    .map_err(|_| DepgraphServiceError::InvalidInput)?;
    let (service, mut snapshot) = health_snapshot_request(store, scan_id.as_deref())?;
    let request = HealthHotspotsRequest::try_new(churn_commit_limit, churn_path, weights)?
        .with_result_filter(path_prefix, node_kind)?;
    let cancellation = CancellationToken::new();
    if output.all {
        let result = service.health_hotspots(&mut snapshot, &request, &cancellation)?;
        print_graph_structured(
            "hotspots",
            &snapshot,
            &health_render::CliHealthFindingsView {
                snapshot_id: result.snapshot_id().as_str(),
                scan_id: result.scan_id(),
                collection_digest: result.collection_digest(),
                findings: result.findings(),
            },
            json,
        )?;
        if !json {
            health_render::print_findings_human(result.findings());
        }
    } else {
        let offset = interactive_query_offset(output.cursor.as_deref());
        let max_items = output
            .max_items
            .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS);
        let result = service.health_hotspots_page(
            &mut snapshot,
            &request,
            offset..offset.saturating_add(max_items),
            &cancellation,
        )?;
        let window = result.window();
        let findings =
            (window.total > 0).then_some((FindingKind::Hotspot, result.confidence(), window.total));
        let summary = health_render::findings_page_summary(findings);
        print_health_finding_page(
            "hotspots",
            result.scan_id(),
            result.snapshot_id().as_str(),
            window,
            summary,
            &hotspots_page_context(&request, result.collection_digest()),
            &output,
            json,
            Some(&snapshot),
        )?;
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn run_health_findings(
    store: Option<PathBuf>,
    scan_id: Option<&str>,
    kind: &[String],
    severity: &[String],
    confidence: &[String],
    baseline: Option<&std::path::Path>,
    min_severity: Option<&str>,
    min_confidence: Option<&str>,
    allow_partial: bool,
    json: bool,
    output: &InteractiveOutputArgs,
) -> Result<u8> {
    let kinds = health_render::parse_snapshot_kinds(kind)
        .map_err(|_| DepgraphServiceError::InvalidInput)?;
    let severities = health_render::parse_severities(severity)
        .map_err(|_| DepgraphServiceError::InvalidInput)?;
    let confidences = health_render::parse_confidences(confidence)
        .map_err(|_| DepgraphServiceError::InvalidInput)?;
    let (service, mut snapshot) = health_snapshot_request(store, scan_id)?;
    let request =
        HealthFindingsRequest::try_new(kinds, severities, confidences, MAX_HEALTH_FINDINGS)?
            .with_allow_partial(allow_partial);
    let result = service.health_findings(&mut snapshot, &request, &CancellationToken::new())?;
    if output.all {
        print_graph_structured(
            "health.list",
            &snapshot,
            &health_render::CliHealthListView {
                snapshot_id: result.snapshot_id().as_str(),
                scan_id: result.scan_id(),
                collection_digest: result.collection_digest(),
                findings: result.findings(),
                partial_ranges: result.partial(),
                execution: result.diagnostics(),
            },
            json,
        )?;
        if !json {
            health_render::print_findings_human(result.findings());
        }
    } else {
        print_health_finding_page(
            "health.list",
            result.scan_id(),
            result.snapshot_id().as_str(),
            InteractiveQueryWindow::whole(result.findings()),
            summary_of(result.findings()),
            &findings_page_context(&request, result.collection_digest(), result.partial()),
            output,
            json,
            Some(&snapshot),
        )?;
    }
    if health_render::evaluate_baseline_gate(
        baseline,
        result.findings(),
        min_severity,
        min_confidence,
        json,
    )? {
        Ok(1)
    } else {
        Ok(0)
    }
}

/// Page context for `depgraph health list` and `depgraph cleanup`.
///
/// The cursor is bound to this value, so it must be the same in every process
/// that asks for the same findings. Execution diagnostics are not: the peak
/// memory and the checkpoint reuse change from one run to the next.
pub(crate) fn findings_page_context(
    request: &HealthFindingsRequest,
    collection_digest: &str,
    partial_ranges: bool,
) -> serde_json::Value {
    serde_json::json!({
        "collection_digest": collection_digest,
        "kinds": request.kinds().iter().map(|kind| kind.as_str()).collect::<Vec<_>>(),
        "severities": request.severities().iter().map(|severity| severity.as_str()).collect::<Vec<_>>(),
        "confidences": request.confidences().iter().map(|confidence| confidence.as_str()).collect::<Vec<_>>(),
        "partial_ranges": partial_ranges,
    })
}

/// Page context for `depgraph hotspots`.
///
/// An unrestricted result keeps the pre-#543 context so its cursor bytes are
/// unchanged; each result filter binds the cursor only when set.
pub(crate) fn hotspots_page_context(
    request: &HealthHotspotsRequest,
    collection_digest: &str,
) -> serde_json::Value {
    let mut context = serde_json::json!({
        "collection_digest": collection_digest,
        "churn_commit_limit": request.churn_commit_limit(),
        "churn_path_filter": request.churn_path_filter(),
        "weights": request.weights().as_map(),
    });
    if !request.path_prefixes().is_empty() {
        context["path_prefixes"] = serde_json::json!(request.path_prefixes());
    }
    if !request.node_kinds().is_empty() {
        context["node_kinds"] = serde_json::json!(request.node_kinds());
    }
    context
}

fn summary_of(findings: &[HealthFinding]) -> InteractiveQuerySummary {
    let findings = findings.iter();
    health_render::findings_page_summary(
        findings.map(|finding| (finding.kind, finding.confidence, 1)),
    )
}

#[allow(clippy::too_many_arguments)]
fn print_health_finding_page(
    command: &'static str,
    scan_id: &str,
    snapshot_id: &str,
    findings: InteractiveQueryWindow<'_, HealthFinding>,
    summary: InteractiveQuerySummary,
    context: &serde_json::Value,
    output: &InteractiveOutputArgs,
    json: bool,
    snapshot: Option<&SnapshotReadRequest>,
) -> Result<()> {
    let max_items = output
        .max_items
        .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS);
    let max_bytes = output
        .max_bytes
        .unwrap_or(DEFAULT_INTERACTIVE_QUERY_MAX_BYTES);
    validate_interactive_query_bounds(max_items, max_bytes, None)?;
    let traversed_items = findings.total.try_into().unwrap_or(u64::MAX);
    let page = paginate_interactive_query_window(
        findings,
        summary,
        InteractiveQueryPageRequest {
            command,
            scan_id,
            snapshot_id,
            context,
            cursor: output.cursor.as_deref(),
            max_items,
            max_bytes: snapshot.map_or(Ok(max_bytes), |snapshot| {
                partial_page_budget(snapshot, max_bytes)
            })?,
            traversal_complete: true,
            traversed_items,
            root: None,
            diagnostics: Vec::new(),
        },
    )?;
    if let Some(snapshot) = snapshot {
        print_graph_page(&page, json, snapshot, max_bytes)?;
    } else {
        print_interactive_page(&page, json)?;
    }
    if !json {
        health_render::print_findings_human(&page.items);
    }
    Ok(())
}
