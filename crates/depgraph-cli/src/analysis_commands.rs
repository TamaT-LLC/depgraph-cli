use crate::cli_args::{InitArgs, ProfileCommands, ResolveArgs, ScanArgs};
use crate::health_commands::print_unevaluated_references;
use crate::service::{
    canonical_directory, normalize_cli_repository_file, project_exec_service,
    repository_write_service, snapshot_read_service, store_path, store_write_service,
};
use anyhow::{Context, Result};
use depgraph_core::service::{
    DepgraphServiceError, ProfilePlanRequest, RepositoryFileError, RepositoryInitRequest,
    ResolveBuildRequest, ScanRequest,
};
use depgraph_core::{
    BuildOutcomeKind, CancellationToken, RepositoryProfilePlanPreview, ScanCacheMode,
    profile_selection_human_summary, read_compiler_pack_requirement,
};
use depgraph_protocol::canonical_json;
use std::path::PathBuf;

pub(crate) fn init(args: InitArgs, store: Option<PathBuf>) -> Result<u8> {
    let InitArgs { path, force } = args;
    let root = canonical_directory(path)?;
    let store_path = store_path(store, &root)?;
    let service = repository_write_service(&root, &store_path)?;
    let initialized = match service.repository_init(
        &RepositoryInitRequest::new(force),
        &CancellationToken::new(),
    ) {
        Ok(initialized) => initialized,
        Err(DepgraphServiceError::RepositoryFile {
            reason: RepositoryFileError::AlreadyExists,
        }) => anyhow::bail!(".depgraph.toml already exists; use --force to overwrite"),
        Err(error) => return Err(error.into()),
    };
    println!(
        "initialized {}",
        root.join(initialized.output_path().as_str()).display()
    );
    Ok(0)
}

pub(crate) async fn scan(args: ScanArgs, store: Option<PathBuf>) -> Result<u8> {
    run_scan(args, store).await.map_err(|error| {
        if error
            .chain()
            .any(|cause| cause.is::<depgraph_core::config::ScanInputError>())
        {
            error.context(DepgraphServiceError::InvalidInput)
        } else {
            error
        }
    })
}

async fn run_scan(args: ScanArgs, store: Option<PathBuf>) -> Result<u8> {
    let ScanArgs {
        exclude,
        profile,
        path,
        strict,
        fail_on,
        json,
        no_cache,
        plan,
        split_plan,
    } = args;
    let root = canonical_directory(path)?;
    let store_path = store_path(store, &root)?;
    let options = depgraph_core::scan::ScanOptions {
        exclude,
        profiles: profile,
    };
    if plan || split_plan {
        let config = depgraph_core::Config::load(&root)?;
        return options.with_plan(config, |config| {
            let plan = depgraph_core::analysis_plan::plan_analysis_units(
                &root,
                config,
                Some(&store_path),
            )?;
            if split_plan {
                let split =
                    depgraph_core::analysis_split::plan_default_split(&root, config, &plan)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&split)?);
                } else {
                    print_split_plan(&split);
                }
                return Ok(0);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("analysis plan: {}", plan.digest()?);
                for unit in plan.executable_units() {
                    println!(
                        "{} {}: {} files, {} dependencies{}",
                        unit.adapter.as_str(),
                        unit.unit_root,
                        unit.source_paths.len(),
                        unit.dependency_ids.len(),
                        if unit.unknown_dependencies {
                            " (dependency scope incomplete)"
                        } else {
                            ""
                        },
                    );
                    print_plan_unknown_references(unit);
                }
            }
            Ok(0)
        });
    }
    let service = store_write_service(&root, &store_path)?;
    let result = options
        .scan(
            &service,
            &ScanRequest::new(
                strict,
                if no_cache {
                    ScanCacheMode::Disabled
                } else {
                    ScanCacheMode::Enabled
                },
            ),
        )
        .await?;
    let mut outcome = result.into_outcome();
    // 解析失敗や strict の終了コード、core の昇格判定は変更しない。
    if outcome.exit_code == 0
        && let (Some(threshold), Some(policy)) = (fail_on, &outcome.policy)
        && !policy.gate_passed(threshold)
    {
        outcome.exit_code = 1;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!("scan: {}", outcome.scan_id);
        println!("status: {}", outcome.status);
        println!(
            "files: {}/{} analyzed ({} skipped)",
            outcome.coverage.files_analyzed,
            outcome.coverage.files_discovered,
            outcome.coverage.files_skipped
        );
        println!(
            "sites: {} resolved, {} candidates, {} external, {} unresolved",
            outcome.coverage.resolved,
            outcome.coverage.candidates,
            outcome.coverage.external,
            outcome.coverage.unresolved
        );
        print_analysis_diagnosis(&outcome);
        for diagnostic in &outcome.diagnostics {
            eprintln!(
                "{} [{}] {}",
                diagnostic.severity, diagnostic.code, diagnostic.message
            );
        }
        if let Some(error) = &outcome.error {
            eprintln!("error: {error}");
        }
        if let Some(policy) = &outcome.policy {
            println!(
                "policy: {} errors, {} warnings, {} suppressed",
                policy.summary.errors, policy.summary.warnings, policy.summary.suppressed
            );
            for violation in &policy.violations {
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
                &policy.unevaluated_references,
                policy.unevaluated_references_incomplete,
            );
        }
        for event in &outcome.cache_events {
            println!(
                "cache {}: {} ({})",
                event.layer.as_str(),
                event.outcome,
                event.reason
            );
        }
        println!("store: {}", store_path.display());
    }
    Ok(outcome.exit_code)
}

pub(crate) fn profiles(command: ProfileCommands, store: Option<PathBuf>) -> Result<u8> {
    match command {
        ProfileCommands::Plan {
            path,
            profile_budget,
            profiles_file,
            json,
        } => {
            let requested_root =
                std::path::absolute(&path).context("profile planning root is unavailable")?;
            let root = canonical_directory(path)?;
            let store_path = store_path(store, &root)?;
            let service = snapshot_read_service(&root, &store_path)?;
            let profiles_file = profiles_file
                .map(|path| normalize_cli_repository_file(&requested_root, &root, &path))
                .transpose()?;
            let preview = service.profile_plan_cancellable(
                &ProfilePlanRequest {
                    profile_budget,
                    profiles_document: None,
                    profiles_file,
                },
                &CancellationToken::new(),
            )?;
            print_profile_plan(&preview, json)?;
            Ok(0)
        }
    }
}

pub(crate) async fn resolve(args: ResolveArgs, store: Option<PathBuf>) -> Result<u8> {
    let ResolveArgs {
        build,
        path,
        allow_project_code,
        rust_compiler_precise,
        compiler_pack_requirement,
        json,
    } = args;
    debug_assert!(build, "clap requires --build");
    if rust_compiler_precise {
        require_compiler_precise_consent(build, allow_project_code, rust_compiler_precise)?;
    } else {
        require_build_consent(allow_project_code)?;
    }
    let root = canonical_directory(path)?;
    let store_path = store_path(store, &root)?;
    let compiler_pack_requirement = compiler_pack_requirement
        .map(|path| read_compiler_pack_requirement(&path))
        .transpose()?;
    let request = ResolveBuildRequest::new(true, rust_compiler_precise, compiler_pack_requirement);
    let service = project_exec_service(&root, &store_path)?;
    let cancellation = CancellationToken::new();
    let signal_token = cancellation.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal_token.cancel();
    });
    let result = service
        .resolve_build_cancellable(&request, &cancellation)
        .await?;
    let outcome = result.execution();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "command": "resolve",
                "data": {
                    "build_run": outcome.audit.run_id,
                    "status": outcome.audit.outcome,
                    "diagnostic": outcome.audit.diagnostic_code,
                    "exit_code": outcome.audit.exit_code,
                    "log_path": outcome.child_stderr_log_path.as_ref().map(|path| path.display().to_string()),
                    "stderr_truncated": outcome.audit.stderr_truncated,
                    "stderr_tail": outcome.child_stderr_tail,
                    "project_code_executed": outcome.project_code_executed,
                    "build_evidence": result.evidence_status(),
                    "store": store_path.display().to_string(),
                }
            }))?
        );
    } else {
        if let Some(ledger) = outcome.rust_compiler_invocation_ledger.as_ref() {
            println!("Rust compiler invocations: {}", ledger.entries.len());
            println!("Rust compiler invocation ledger digest: {}", ledger.digest);
        }
        if let Some(ledger) = outcome.rust_compiler_mir_ledger.as_ref() {
            let body_count = ledger
                .entries
                .iter()
                .map(|entry| entry.bodies.len())
                .sum::<usize>();
            println!("Rust typed MIR bodies: {body_count}");
            println!("Rust typed MIR ledger digest: {}", ledger.digest);
        }
        if let Some(unit_graph) = outcome.rust_cargo_unit_graph.as_ref() {
            println!("Cargo units: {}", unit_graph.units.len());
            println!("Cargo unit graph digest: {}", unit_graph.digest);
        }
        println!("build run: {}", outcome.audit.run_id);
        println!("status: {:?}", outcome.audit.outcome);
        println!("project code executed: {}", outcome.project_code_executed);
        println!("build evidence: {}", result.evidence_status());
        println!(
            "build cache lookup: {} ({})",
            result.cache_lookup_status(),
            result.cache_lookup_reason()
        );
        println!("build cache: {}", result.build_cache_status());
        println!("network isolation: {:?}", outcome.audit.network_isolation);
        println!("execution isolation: {:?}", outcome.audit.isolation);
        println!(
            "source non-mutation guaranteed: {}",
            outcome.audit.source_mutation.non_mutation_guaranteed
        );
        if let Some(diagnostic) = &outcome.audit.diagnostic_code {
            println!("diagnostic: {diagnostic}");
        }
        if let Some(failure) = &outcome.audit.compiler_failure {
            println!("compiler Cargo unit: {}", failure.unit_id);
            println!(
                "compiler Cargo unit context: kind={}, mode={}, platform={}",
                failure.unit_kind, failure.mode, failure.cargo_platform
            );
        }
        if let Some(diagnostic) = &outcome.audit.isolation_diagnostic {
            eprintln!("warning: {diagnostic}");
        }
        if let Some(path) = &outcome.child_stderr_log_path {
            println!("stderr log: {}", path.display());
        }
        if let Some(tail) = &outcome.child_stderr_tail {
            eprintln!("--- build stderr (redacted tail) ---");
            eprintln!("{tail}");
        }
        println!("store: {}", store_path.display());
    }
    Ok(match outcome.audit.outcome {
        BuildOutcomeKind::Completed => 0,
        BuildOutcomeKind::SecurityFailed => 4,
        BuildOutcomeKind::Failed | BuildOutcomeKind::TimedOut | BuildOutcomeKind::Cancelled => 3,
    })
}

const BUILD_CONSENT_REQUIRED: &str = "project code execution permission denied: `resolve --build` may execute untrusted build tools, configuration, plugins, build scripts, and proc macros; rerun this invocation with `--allow-project-code` only after reviewing the target repository";
const COMPILER_PRECISE_CONSENT_REQUIRED: &str = "project code execution permission denied: Rust compiler-precise execution requires the independent `--build`, `--allow-project-code`, and `--rust-compiler-precise` flags on this invocation";

pub(crate) fn require_build_consent(allow_project_code: bool) -> Result<()> {
    if !allow_project_code {
        anyhow::bail!(BUILD_CONSENT_REQUIRED);
    }
    Ok(())
}

pub(crate) fn require_compiler_precise_consent(
    build: bool,
    allow_project_code: bool,
    rust_compiler_precise: bool,
) -> Result<()> {
    if !build || !allow_project_code || !rust_compiler_precise {
        anyhow::bail!(COMPILER_PRECISE_CONSENT_REQUIRED);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn requires_build_attempt(
    outcome: &BuildOutcomeKind,
    has_compiler_mir_ledger: bool,
    has_compiler_invocation_ledger: bool,
    has_cargo_unit_graph: bool,
) -> bool {
    !matches!(outcome, BuildOutcomeKind::Completed)
        || has_compiler_mir_ledger
        || (!has_compiler_invocation_ledger && !has_cargo_unit_graph)
}

fn print_plan_unknown_references(unit: &depgraph_core::analysis_plan::AnalysisUnit) {
    let mut diagnosis = depgraph_core::analysis_unit_diagnosis::AnalysisUnitDiagnosis::default();
    diagnosis.set_plan_unknown_references(unit);
    if diagnosis.unknown_dependencies == 0 {
        return;
    }
    println!("  unknown dependencies: {}", diagnosis.unknown_dependencies);
    print_diagnosis_examples(&diagnosis);
}

fn print_diagnosis_examples(
    diagnosis: &depgraph_core::analysis_unit_diagnosis::AnalysisUnitDiagnosis,
) {
    for example in &diagnosis.examples {
        println!(
            "  {}: {} ({})",
            example.category,
            example.specifier.as_deref().unwrap_or("-"),
            example.path.as_deref().unwrap_or("unknown path")
        );
    }
}

/// Human summary of the per-unit diagnosis.  It prints only facts the scan
/// recorded; a unit without a worker stream says so instead of showing zeros.
fn print_analysis_diagnosis(outcome: &depgraph_core::ScanOutcome) {
    if let Some(coverage) = &outcome.analysis_coverage {
        println!(
            "analysis units: {}/{} completed, {} semantic-complete",
            coverage.completed_units, coverage.expected_units, coverage.semantic_complete_units
        );
    }
    let Some(analysis) = &outcome.analysis else {
        return;
    };
    let mut stages = std::collections::BTreeMap::<&str, (usize, usize)>::new();
    for unit in &analysis.units {
        let entry = stages.entry(unit.stage.as_str()).or_default();
        entry.0 += 1;
        entry.1 += usize::from(unit.reused);
    }
    for (stage, (total, reused)) in &stages {
        println!("reuse {stage}: {reused}/{total} units");
    }
    // Why units that could have replayed ran, by stage and reason.
    let mut reruns = std::collections::BTreeMap::<(&str, &str), usize>::new();
    for unit in &analysis.units {
        for reason in unit
            .diagnosis
            .iter()
            .flat_map(|diagnosis| &diagnosis.rerun_reasons)
        {
            *reruns
                .entry((unit.stage.as_str(), reason.as_str()))
                .or_default() += 1;
        }
    }
    for stage in stages.keys() {
        let reasons = reruns
            .iter()
            .filter(|((rerun_stage, _), _)| rerun_stage == stage)
            .map(|((_, reason), count)| format!("{reason} {count}"))
            .collect::<Vec<_>>();
        if !reasons.is_empty() {
            println!("re-run {stage}: {}", reasons.join(", "));
        }
    }
    for unit in &analysis.units {
        let Some(diagnosis) = &unit.diagnosis else {
            continue;
        };
        // Semantic units explain why they are not semantic-complete; other
        // stages are listed only when they produced no worker result.
        let show = if unit.stage == "semantic" {
            diagnosis.unknown_dependencies > 0
                || !diagnosis
                    .worker
                    .as_ref()
                    .is_some_and(|worker| worker.semantic_complete)
        } else {
            diagnosis.worker.is_none()
        };
        if !show {
            continue;
        }
        let worker = match &diagnosis.worker {
            Some(worker) => format!(
                "unresolved sites {}, missing external declarations {}, missing module declarations {}, TypeScript diagnostics {}, reasons [{}]",
                worker.unresolved_sites,
                worker.missing_external_declarations,
                worker.missing_module_declarations,
                worker.typescript_diagnostics,
                worker.incomplete_reasons.join(", ")
            ),
            None => "no worker result".to_owned(),
        };
        println!(
            "unit {} [{}]: unknown dependencies {}, {worker}; checkpoint {}",
            unit.unit_id, unit.stage, diagnosis.unknown_dependencies, diagnosis.checkpoint
        );
        print_diagnosis_examples(diagnosis);
    }
}

/// Explain every execution unit of a split plan: what it owns, what its
/// loader reads, what it only references, how much work that is, and why it
/// was (or was not) split.
fn print_split_plan(split: &depgraph_core::analysis_split::AnalysisSplitPlan) {
    println!(
        "analysis split plan: {} (discovery plan {})",
        split.split_plan_id, split.plan_id
    );
    println!(
        "budget: {} concurrent units, {} files / {} bytes per unit, {} context bytes, {}s worker timeout",
        split.budget.max_concurrent_units,
        split.budget.max_unit_source_files,
        split.budget.max_unit_source_bytes,
        split.budget.max_context_source_bytes,
        split.budget.worker_timeout_seconds,
    );
    println!(
        "parallelism: {} effective of {} allowed, {} waves, {} bytes admitted worker memory",
        split.parallelism.effective_concurrency,
        split.parallelism.max_concurrent_units,
        split.parallelism.waves.len(),
        split.parallelism.admitted_memory_bytes,
    );
    for unit in &split.execution_units {
        let reasons = unit
            .split_reasons
            .iter()
            .map(|reason| reason.as_str())
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{} {} {} [{}/{}] {}: owns {} files ({} bytes); loader {} reads {} files ({} bytes){}; references {} files ({} bytes) at {} across {} units; weight {}{}; reasons {}",
            unit.adapter.as_str(),
            unit.ownership.unit_root,
            unit.stage.as_str(),
            unit.batch_index + 1,
            unit.batch_count,
            unit.split_kind.as_str(),
            unit.estimate.owned_file_count,
            unit.estimate.owned_source_bytes,
            unit.loader.kind.as_str(),
            unit.estimate.loader_file_count,
            unit.estimate.loader_source_bytes,
            if unit.loader.input_split {
                " (input split)"
            } else {
                ""
            },
            unit.estimate.reference_file_count,
            unit.estimate.reference_source_bytes,
            unit.loader.reference_depth.as_str(),
            unit.estimate.dependency_closure_units,
            unit.estimate.weight,
            if unit.estimate.over_budget {
                " (over budget)"
            } else {
                ""
            },
            reasons,
        );
    }
    for limitation in &split.limitations {
        println!("limitation: {}", limitation.as_str());
    }
}

fn print_profile_plan(preview: &RepositoryProfilePlanPreview, json: bool) -> Result<()> {
    if json {
        println!("{}", canonical_json(&serde_json::to_value(preview)?));
        return Ok(());
    }
    let plan = &preview.plan;
    println!("{}", profile_selection_human_summary(plan)?);
    println!("contract: {}", plan.contract_version);
    println!(
        "mode: {}",
        canonical_json(&serde_json::to_value(plan.selection_mode)?)
    );
    println!("plan: {}", plan.plan_id);
    println!("input: {}", plan.input_digest);
    println!(
        "repository: {}",
        canonical_json(&serde_json::to_value(&plan.input.repository)?)
    );
    println!(
        "limits: {}",
        canonical_json(&serde_json::to_value(&plan.input.limits)?)
    );
    println!(
        "compatibility: {}",
        canonical_json(&serde_json::to_value(&plan.input.compatibility_ids)?)
    );
    println!(
        "host contexts: {}",
        canonical_json(&serde_json::to_value(&plan.input.host_contexts)?)
    );
    println!(
        "toolchain guidance: {}",
        canonical_json(&serde_json::to_value(&preview.toolchain_guidance)?)
    );
    println!(
        "config migration: {}",
        canonical_json(&serde_json::to_value(&preview.config_migration)?)
    );
    for candidate in &plan.candidates {
        println!(
            "candidate {}: {}",
            candidate.profile_id,
            canonical_json(&serde_json::to_value(candidate)?)
        );
    }
    for selected in &plan.selected {
        println!(
            "selected {}: {}",
            selected.profile_id,
            canonical_json(&serde_json::to_value(selected)?)
        );
    }
    for omitted in &plan.omitted {
        println!(
            "omitted {}: {}",
            omitted.profile_id,
            canonical_json(&serde_json::to_value(omitted)?)
        );
    }
    for excluded in &plan.policy_excluded {
        println!(
            "excluded {}: {}",
            excluded.id,
            canonical_json(&serde_json::to_value(excluded)?)
        );
    }
    for discovery in &plan.discovery {
        println!(
            "discovery: {}",
            canonical_json(&serde_json::to_value(discovery)?)
        );
    }
    println!(
        "summary: {}",
        canonical_json(&serde_json::to_value(&plan.summary)?)
    );
    Ok(())
}
