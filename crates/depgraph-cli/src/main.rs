use crate::cli_args::{Cli, Commands};
use crate::error::{error_exit_code, error_hint};
use anyhow::Result;
use clap::Parser;
use std::process::ExitCode;

mod agent_config;
mod analysis_commands;
mod cli_args;
mod error;
mod graph_commands;
mod graph_render;
mod health_commands;
mod health_render;
mod host_commands;
mod mcp_setup;
mod output;
mod service;
mod snapshot_commands;
mod snapshot_diff;
mod store_commands;

#[cfg(test)]
mod tests;

// Clap builds the complete command graph before handling `--version` or `--help`.
// Keep that work off Windows' 1 MiB process-main stack, with Unix-sized headroom.
const CLI_MAIN_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    // A packaged release must never fall back to development worker overrides
    // when its signed layout is incomplete. Every command, including the
    // daemon, runs in a process that entered here, so set the policy before
    // any of them can look up a worker.
    #[cfg(feature = "packaged")]
    depgraph_core::worker::require_release_manifest();
    let cli_thread = match std::thread::Builder::new()
        .name("depgraph-cli-main".to_owned())
        .stack_size(CLI_MAIN_STACK_BYTES)
        .spawn(cli_main)
    {
        Ok(thread) => thread,
        Err(error) => {
            eprintln!("error: failed to start the depgraph CLI thread: {error}");
            return ExitCode::FAILURE;
        }
    };
    match cli_thread.join() {
        Ok(exit_code) => exit_code,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::main]
async fn cli_main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    match run(Cli::parse()).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error:#}");
            if let Some(hint) = error_hint(&error) {
                eprintln!("hint: {hint}");
            }
            ExitCode::from(error_exit_code(&error))
        }
    }
}

async fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Mcp { command } => host_commands::mcp(command, cli.store),
        Commands::AgentConfig(args) => host_commands::agent_config(args, cli.store),
        Commands::Init(args) => analysis_commands::init(args, cli.store),
        Commands::Scan(args) => analysis_commands::scan(args, cli.store).await,
        Commands::Profiles { command } => analysis_commands::profiles(command, cli.store),
        Commands::Daemon { command } => host_commands::daemon(command, cli.store).await,
        Commands::Resolve(args) => analysis_commands::resolve(args, cli.store).await,
        Commands::Doctor(args) => host_commands::doctor(args, cli.store),
        Commands::Deps(args) => graph_commands::deps(args, cli.store, cli.scan_id),
        Commands::Dependents(args) => graph_commands::dependents(args, cli.store, cli.scan_id),
        Commands::Why(args) => graph_commands::why(args, cli.store, cli.scan_id),
        Commands::Impact(args) => graph_commands::impact(args, cli.store, cli.scan_id),
        Commands::DeletedImpact(args) => graph_commands::deleted_impact(args, cli.store),
        Commands::AffectedTests(args) => {
            graph_commands::affected_tests(args, cli.store, cli.scan_id)
        }
        Commands::Cycles(args) => graph_commands::cycles(args, cli.store, cli.scan_id),
        Commands::Unresolved(args) => graph_commands::unresolved(args, cli.store, cli.scan_id),
        Commands::Query(args) => graph_commands::query(args, cli.store, cli.scan_id),
        Commands::Runtime { command } => health_commands::runtime(command, cli.store, cli.scan_id),
        Commands::Snapshot { command } => {
            snapshot_commands::snapshot(command, cli.store, cli.scan_id)
        }
        Commands::Diff(args) => snapshot_commands::diff(args, cli.store),
        Commands::Policy(args) => health_commands::policy(args, cli.store),
        Commands::Health(args) => health_commands::health(args, cli.store, cli.scan_id),
        Commands::Cleanup(args) => health_commands::cleanup(args, cli.store, cli.scan_id),
        Commands::Audit(args) => health_commands::audit(args, cli.store, cli.scan_id),
        Commands::Hotspots(args) => health_commands::hotspots(args, cli.store, cli.scan_id),
        Commands::Export(args) => snapshot_commands::export(args, cli.store, cli.scan_id),
        Commands::Store { command } => store_commands::store(command, cli.store, cli.scan_id),
    }
}
