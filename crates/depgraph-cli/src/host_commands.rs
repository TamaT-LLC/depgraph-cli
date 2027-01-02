use crate::agent_config::{AgentConfigRequest, generate as generate_agent_config};
use crate::cli_args::{AgentConfigArgs, DaemonCommands, DoctorArgs, McpCommands};
use crate::mcp_setup::{self, McpHost, McpScope, McpWorkflowRequest, StateRetention};
use crate::service::{
    InvocationStore, canonical_directory, daemon_control_service, snapshot_read_service, store_path,
};
use anyhow::{Context, Result};
use depgraph_agent_contract::{AgentDaemonStatus, AgentDoctor};
use depgraph_core::service::{DepgraphServiceError, DoctorRequest};
use depgraph_core::{CancellationToken, DaemonStatus};
use std::path::PathBuf;

pub(crate) fn mcp(command: McpCommands, store: Option<PathBuf>) -> Result<u8> {
    match command {
        McpCommands::Setup { host, scope, root } => {
            run_mcp_setup_workflow(host.into(), scope.into(), root, store, false, "setup")?;
        }
        McpCommands::Update { host, scope, root } => {
            run_mcp_setup_workflow(host.into(), scope.into(), root, store, true, "update")?;
        }
        McpCommands::Status { host, scope, root } => {
            let host = McpHost::from(host);
            let scope = McpScope::from(scope);
            let request = McpWorkflowRequest {
                host,
                scope,
                requested_root: root,
                explicit_store: store,
            };
            let output = mcp_setup::status(&request)?;
            println!("MCP status: ready");
            println!("scope: {}", scope.as_str());
            println!("root: {}", output.root.display());
            println!("store: {}", output.store.display());
            println!("runtime: {}", output.runtime.display());
            println!("compiler pack: {}", output.compiler_pack.display());
            println!("snapshot: {}", output.snapshot_id);
            println!("MCP tools: {}", output.tool_count);
            println!("server name: {}", output.server_name);
            println!(
                "{} config: {} (verified)",
                host.display_name(),
                output.config.display()
            );
            if let Some(hint) = output.trust_hint {
                println!("hint: {hint}");
            }
        }
        McpCommands::Uninstall { host, scope, root } => {
            let host = McpHost::from(host);
            let scope = McpScope::from(scope);
            let request = McpWorkflowRequest {
                host,
                scope,
                requested_root: root,
                explicit_store: store,
            };
            let output = mcp_setup::uninstall(&request)?;
            println!("MCP uninstall: complete");
            println!("scope: {}", scope.as_str());
            println!("root: {}", output.root.display());
            println!("store: {}", output.store.display());
            println!("server name: {}", output.server_name);
            println!(
                "{} config: {} ({})",
                host.display_name(),
                output.config.display(),
                if output.config_changed {
                    "depgraph entry removed"
                } else {
                    "already absent"
                }
            );
            println!(
                "repository state files removed: {}",
                output.removed_state_files
            );
            match output.state_retention {
                StateRetention::NotRetained => {}
                StateRetention::OtherEntryRemains => println!(
                    "repository state was retained because another scoped host entry remains"
                ),
                StateRetention::InspectionFailed => println!(
                    "repository state was retained because another host configuration could not be inspected; fix it and rerun uninstall"
                ),
            }
            println!("shared verified artifacts were retained");
        }
    }
    Ok(0)
}

pub(crate) fn agent_config(args: AgentConfigArgs, store: Option<PathBuf>) -> Result<u8> {
    let AgentConfigArgs {
        root,
        release_archive,
        release_checksum,
        release_evidence,
        trusted_release_evidence_sha256,
        release_manifest,
        compiler_pack_requirement,
        host,
        profile,
        acknowledge_privileged_effects,
        acknowledge_project_exec_human_confirmation,
    } = args;
    let store = store.context("agent-config requires an explicit global --store PATH")?;
    let profile = depgraph_agent_contract::AgentHostCapabilityProfile::from(profile);
    eprintln!("agent-config profile: {}", profile.as_str());
    let capability_names = profile
        .capabilities()
        .iter()
        .map(|capability| depgraph_agent_contract::agent_host_capability_name(*capability))
        .collect::<Vec<_>>()
        .join(", ");
    eprintln!("agent-config capabilities: {capability_names}");
    eprintln!("agent-config effects: {}", profile.effect_summary());
    if profile.permits_project_execution() {
        eprintln!(
            "agent-config responsibility: the host must obtain an independent human decision for every project-code execution request"
        );
    }
    let host = depgraph_agent_contract::AgentHostFormat::from(host);
    let output = generate_agent_config(&AgentConfigRequest {
        root: &root,
        store: &store,
        release_archive: &release_archive,
        release_checksum: &release_checksum,
        release_evidence: &release_evidence,
        trusted_release_evidence_sha256: &trusted_release_evidence_sha256,
        release_manifest: &release_manifest,
        compiler_pack_requirement: &compiler_pack_requirement,
        format: host,
        profile,
        acknowledge_privileged_effects,
        acknowledge_project_exec_human_confirmation,
    })?;
    eprintln!(
        "agent-config preflight: verified depgraph {} for {} ({}) from official release {} ({})",
        output.release_version,
        output.target,
        output.archive_sha256,
        output.release_tag,
        output.release_evidence_sha256
    );
    eprintln!(
        "agent-config binding: root={} store={} snapshot={}",
        output.canonical_root.display(),
        output.canonical_store.display(),
        output.current_snapshot_id
    );
    eprintln!(
        "agent-config connection: initialize, tools/list ({} tools), and get_context verified",
        output.tool_count
    );
    eprintln!(
        "agent-config output: {} configuration follows on stdout; no host file was changed",
        host.as_str()
    );
    println!("{}", output.configuration);
    Ok(0)
}

pub(crate) async fn daemon(command: DaemonCommands, store: Option<PathBuf>) -> Result<u8> {
    match command {
        DaemonCommands::Start { path, strict, json } => {
            let root = canonical_directory(path)?;
            let store_path = store_path(store, &root)?;
            let service = daemon_control_service(&root, &store_path)?;
            let cancellation = CancellationToken::new();
            let signal = tokio::spawn({
                let cancellation = cancellation.clone();
                async move {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        cancellation.cancel();
                    }
                }
            });
            let status_path = {
                let mut path = service.config().store_path().as_os_str().to_os_string();
                path.push(".daemon-status.json");
                PathBuf::from(path)
            };
            let stopped = service
                .daemon_start_foreground_with_running_cancellable(strict, &cancellation, || {
                    if !json {
                        println!("daemon: started");
                        println!("status: {}", status_path.display());
                    }
                })
                .await?;
            signal.abort();
            if json {
                print_daemon_status(&stopped, true)?;
            } else {
                println!("daemon: stopped");
            }
            Ok(0)
        }
        DaemonCommands::Status { path, json } => {
            let root = canonical_directory(path)?;
            let store_path = store_path(store, &root)?;
            let service = snapshot_read_service(&root, &store_path)?;
            let status = service.daemon_status_cancellable(&CancellationToken::new())?;
            print_daemon_status(&status, json)?;
            Ok(0)
        }
        DaemonCommands::Stop { path, json } => {
            let root = canonical_directory(path)?;
            let store_path = store_path(store, &root)?;
            let service = daemon_control_service(&root, &store_path)?;
            let status = match service
                .daemon_stop_cancellable(&CancellationToken::new())
                .await
            {
                Ok(status) => status,
                Err(DepgraphServiceError::Conflict) => {
                    let mut status_path = store_path.as_os_str().to_os_string();
                    status_path.push(".daemon-status.json");
                    anyhow::bail!(
                        "daemon status at {} is stale because no daemon process owns the lifecycle lock",
                        PathBuf::from(status_path).display()
                    );
                }
                Err(error) => return Err(error.into()),
            };
            print_daemon_status(&status, json)?;
            Ok(0)
        }
    }
}

pub(crate) fn doctor(args: DoctorArgs, store: Option<PathBuf>) -> Result<u8> {
    let DoctorArgs {
        json,
        compiler_pack_requirement,
        root,
        summary: _,
        details,
    } = args;
    let invocation_root = std::env::current_dir()?;
    let diagnostic_root = root.map(canonical_directory).transpose()?;
    let service = match &diagnostic_root {
        Some(root) => snapshot_read_service(root, &store_path(store, root)?)?,
        None => InvocationStore::select(store, &invocation_root)?.read_service(&invocation_root)?,
    };
    let result = service.doctor_cancellable(
        &DoctorRequest {
            details,
            use_service_root: diagnostic_root.is_some(),
            compiler_pack_requirement,
        },
        &CancellationToken::new(),
    )?;
    let result = AgentDoctor::from(result);
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_agent_doctor_human(&serde_json::to_value(result)?, details);
    }
    Ok(0)
}

fn run_mcp_setup_workflow(
    host: McpHost,
    scope: McpScope,
    root: PathBuf,
    store: Option<PathBuf>,
    refresh_snapshot: bool,
    operation: &str,
) -> Result<()> {
    let request = McpWorkflowRequest {
        host,
        scope,
        requested_root: root,
        explicit_store: store,
    };
    let output = mcp_setup::setup(&request, refresh_snapshot)?;
    println!("MCP {operation}: ready");
    println!("scope: {}", scope.as_str());
    println!("root: {}", output.root.display());
    println!("store: {}", output.store.display());
    println!("runtime: {}", output.runtime.display());
    println!("compiler pack: {}", output.compiler_pack.display());
    println!("snapshot: {}", output.snapshot_id);
    println!("MCP tools: {}", output.tool_count);
    println!("server name: {}", output.server_name);
    println!(
        "artifacts: {} reused, {} downloaded",
        output.reused_assets, output.downloaded_assets
    );
    println!(
        "{} config: {} ({})",
        host.display_name(),
        output.config.display(),
        if output.config_changed {
            "updated"
        } else {
            "unchanged"
        }
    );
    println!("{}", host.activation_hint(scope));
    Ok(())
}

fn print_daemon_status(status: &DaemonStatus, json: bool) -> Result<()> {
    let status = AgentDaemonStatus::try_from(status.clone())
        .map_err(|_| anyhow::anyhow!("daemon status violates the public contract"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        let status = serde_json::to_value(status)?;
        println!("daemon: {}", status["phase"].as_str().unwrap_or("unknown"));
        println!(
            "pending changes: {}",
            status["pending_change_count"].as_u64().unwrap_or(0)
        );
        for (label, field) in [
            ("last completed", "last_completed_attempt"),
            ("last failed", "last_failed_attempt"),
            ("last cancelled", "last_cancelled_attempt"),
        ] {
            if let Some(attempt_id) = status[field]["attempt_id"].as_str() {
                println!("{label}: {attempt_id}");
            }
        }
    }
    Ok(())
}

fn print_agent_doctor_human(report: &serde_json::Value, details: bool) {
    let kind = report["report_kind"].as_str().unwrap_or("doctor");
    println!("doctor report: {kind}");
    if let Some(protocol) = report["protocol_version"].as_str() {
        println!("protocol: {protocol}");
    }
    for line in agent_doctor_worker_lines(report) {
        println!("{line}");
    }
    if let Some(latest) = report["latest_attempt"].as_object() {
        let status = latest["status"].as_str().unwrap_or("unknown");
        println!("latest attempt: {status}");
    } else {
        println!("latest attempt: none");
    }
    if details {
        println!("details: redacted agent-safe projection");
    }
}

/// One summary line per worker plus its scan impact and explanation, so the
/// human report says how each worker was located and, when it cannot run,
/// which check failed and what a scan gets instead (#569).
pub(crate) fn agent_doctor_worker_lines(report: &serde_json::Value) -> Vec<String> {
    let mut lines = Vec::new();
    for worker in report["workers"].as_array().into_iter().flatten() {
        let text = |field: &str| worker[field].as_str().unwrap_or("unknown");
        let adapter = text("adapter");
        let state = if worker["available"].as_bool() == Some(true) {
            "available".to_owned()
        } else {
            format!(
                "unavailable ({})",
                worker["unavailable_reason"].as_str().unwrap_or("unknown")
            )
        };
        let launch = if worker["root_launch_allowed"].as_bool() == Some(true) {
            "allowed".to_owned()
        } else {
            format!(
                "blocked ({})",
                worker["root_launch_blocked_reason"]
                    .as_str()
                    .unwrap_or("unknown")
            )
        };
        let mut located = text("resolution").to_owned();
        if let Some(artifact) = worker["artifact"].as_str() {
            located.push_str(&format!(" {artifact}"));
        }
        lines.push(format!(
            "worker {adapter}: {state}; located via {located}; integrity {}; root launch {launch}",
            text("integrity")
        ));
        if let Some(requirement) = worker["runtime_requirement"].as_str() {
            lines.push(format!("worker {adapter} runtime: {requirement}"));
        }
        lines.push(format!(
            "worker {adapter} scan impact: {}; {}",
            text("scan_impact"),
            text("diagnostic")
        ));
        if worker["available"].as_bool() != Some(true)
            || worker["root_launch_allowed"].as_bool() != Some(true)
        {
            lines.push(format!("worker {adapter} action: {}", text("remediation")));
        }
    }
    lines
}

#[allow(dead_code)]
fn print_compiler_pack_health_human(report: &depgraph_core::CompilerPackAvailabilityHealth) {
    println!(
        "compiler pack: {} (host={}; policy={})",
        report.status,
        report.host_target.as_deref().unwrap_or("unsupported"),
        report.fallback_policy
    );
    println!("compiler pack diagnostic: {}", report.diagnostic);
    println!("compiler pack action: {}", report.remediation);
}

#[allow(dead_code)]
fn print_doctor_summary_human(report: &depgraph_core::DoctorSummaryReport) {
    println!("doctor report: {}", report.report_kind);
    println!(
        "diagnostic root: {} ({})",
        report.diagnostic_root.path, report.diagnostic_root.source
    );
    println!("protocol: {}", report.protocol_version);
    println!("graph schema: {}", report.graph_schema_version);
    println!("store schema: {}", report.store_schema_version);
    println!(
        "cache entries: {} syntax, {} semantic, {} build, {} compiler-precise",
        report.cache_entries.syntax,
        report.cache_entries.semantic,
        report.cache_entries.build,
        report.cache_entries.compiler_precise,
    );
    print_compiler_pack_health_human(&report.compiler_pack);
    for (toolchain, version) in &report.toolchains {
        let baseline = report
            .supported_baselines
            .get(toolchain)
            .map(String::as_str)
            .unwrap_or("best-effort");
        println!("toolchain {toolchain}: {version} (baseline {baseline})");
        if let Some(remediation) = report.toolchain_remediation.get(toolchain) {
            println!("toolchain {toolchain} remediation: {remediation}");
        }
    }
    for worker in &report.workers {
        if worker.available {
            println!(
                "worker {} artifact: available ({}, {}; protocol={}; {})",
                worker.adapter,
                worker.command.as_deref().unwrap_or_default(),
                worker.version.as_deref().unwrap_or("unknown version"),
                worker.protocol.as_deref().unwrap_or("unknown"),
                worker.integrity
            );
        } else {
            println!(
                "worker {} artifact: unavailable ({})",
                worker.adapter,
                worker.error.as_deref().unwrap_or_default()
            );
        }
        if worker.root_launch_allowed {
            println!("worker {} root launch: allowed", worker.adapter);
        } else {
            println!(
                "worker {} root launch: blocked ({})",
                worker.adapter,
                worker.root_launch_error.as_deref().unwrap_or_default()
            );
        }
    }
    if let Some(scan) = &report.latest_attempt {
        println!(
            "latest attempt: {} ({}) root={}",
            scan.scan_id, scan.status, scan.root
        );
        println!(
            "coverage: {} sites ({} resolved, {} candidates, {} external, {} unresolved), {} skipped files, {} unsupported syntax observations across analysis stages",
            scan.coverage.dependency_sites,
            scan.coverage.resolved,
            scan.coverage.candidates,
            scan.coverage.external,
            scan.coverage.unresolved,
            scan.coverage.files_skipped,
            scan.coverage.unsupported_syntax
        );
        let languages = scan
            .profiles_by_language
            .iter()
            .map(|(language, count)| format!("{language}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "profiles: {} ({languages}); package instances: {}",
            scan.profile_count, scan.package_instance_count
        );
        println!(
            "diagnostics: {} total, {} groups shown, {} groups omitted, {} diagnostics omitted",
            scan.diagnostics.total,
            scan.diagnostics.groups.len(),
            scan.diagnostics.omitted_groups,
            scan.diagnostics.omitted_diagnostics
        );
        for group in &scan.diagnostics.groups {
            println!(
                "  {} {} adapter={}: {}",
                group.severity,
                group.code,
                group.adapter.as_deref().unwrap_or("none"),
                group.count
            );
        }
        for sample in &scan.diagnostics.samples {
            println!(
                "  sample {} {} path={}: {}",
                sample.code,
                sample.id,
                sample.path.as_deref().unwrap_or("none"),
                sample.message
            );
        }
        for coverage in &scan.file_coverage {
            println!(
                "files {}: {} total, {} skipped; sites discovered={} emitted={} skipped={}",
                coverage.adapter,
                coverage.files,
                coverage.skipped_files,
                coverage.discovered_sites,
                coverage.emitted_sites,
                coverage.skipped_sites
            );
        }
        for log in &scan.adapter_logs {
            if log.truncated {
                println!(
                    "worker {} stderr: {} bytes (truncated)",
                    log.adapter, log.stderr_bytes
                );
            }
        }
        println!("project code executed: {}", scan.project_code_executed);
    } else {
        println!("latest attempt: none");
    }
    println!("details: {}", report.detail_command);
}
