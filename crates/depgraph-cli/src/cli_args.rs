use crate::health_render;
use crate::mcp_setup::{McpHost, McpScope};
use clap::{Args, Parser, Subcommand, ValueEnum};
use depgraph_agent_contract::CliAction;
use depgraph_core::policy::PolicyFailOn;
use depgraph_core::service::{MAX_HEALTH_CHURN_COMMITS, StructuralEdgeSelection};
use depgraph_core::symbol_rollup::DependencyRollup;
use depgraph_core::{DEFAULT_EPHEMERAL_TEMP_GRACE_DAYS, DEFAULT_ORPHAN_GRACE_DAYS};
use std::path::PathBuf;

const RESOLVE_LONG_HELP: &str = "\
Observe a project build only after explicit project-code consent.

Web projects declare a versioned `depgraph.build` execution plan in \
package.json. The plan is a JSON object (not a shell command) with:

  adapter          one of next, astro, tanstack-router, tanstack-start
  entrypoint       repository-relative path to a regular file
  version          framework version string (JSON string, not a number)
  timeout_seconds  optional integer between 1 and 3600; default 900

depgraph launches the entrypoint as `node <entrypoint>` with no extra \
arguments, in a temporary staged workspace. It does not run npm/pnpm/yarn \
scripts. The process receives DEPGRAPH_OBSERVER (and NEXT_ADAPTER_PATH for \
Next) plus DEPGRAPH_OUTPUT_DIR. The entrypoint must spawn the real framework \
build and inherit its exit code without modifying project source.

Example package.json fragment:

  \"depgraph\": { \"build\": { \"adapter\": \"next\", \
\"entrypoint\": \"scripts/depgraph-build.mjs\", \"version\": \"16.2.3\", \
\"timeout_seconds\": 900 } }

A Next.js entrypoint example lives at docs/examples/next-depgraph-build.mjs. \
Missing plans fail with a copyable template. Full contract: \
docs/reference/build-mode.md.
";

#[derive(Debug, Parser)]
#[command(
    name = "depgraph",
    version,
    about = "Explainable semantic dependency graph scanner"
)]
pub(crate) struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) store: Option<PathBuf>,

    /// Select a completed scan ID, or explicitly inspect a partial result as attempt:<ID>.
    #[arg(long, global = true, value_name = "ID")]
    pub(crate) scan_id: Option<String>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct InteractiveOutputArgs {
    /// Return the explicit full result instead of the bounded page contract.
    #[arg(
        long,
        conflicts_with_all = ["max_items", "max_bytes", "cursor"]
    )]
    pub(crate) all: bool,
    /// Return at most this many canonical result items.
    #[arg(long, value_name = "N", conflicts_with = "all")]
    pub(crate) max_items: Option<usize>,
    /// Bound the canonical JSON document size in UTF-8 bytes.
    #[arg(long, value_name = "BYTES", conflicts_with = "all")]
    pub(crate) max_bytes: Option<usize>,
    /// Continue from a cursor returned for the same snapshot and query.
    #[arg(long, value_name = "TOKEN", conflicts_with = "all")]
    pub(crate) cursor: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Set up and operate a project- or user-scoped MCP Agent host binding.
    Mcp {
        #[command(subcommand)]
        command: McpCommands,
    },
    /// Inspect, garbage-collect, and prune local SQLite stores.
    Store {
        #[command(subcommand)]
        command: StoreCommands,
    },
    /// Verify one packaged MCP launch tuple and print an Agent host configuration.
    AgentConfig(AgentConfigArgs),
    /// Create a versioned .depgraph.toml without scanning the project.
    Init(InitArgs),
    /// Safely scan supported workspaces without executing project code.
    Scan(ScanArgs),
    /// Preview the bounded default or explicit profile set without launching workers.
    Profiles {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    /// Start, inspect, or stop the repository watcher daemon.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommands,
    },
    /// Observe a project build only after explicit project-code consent.
    #[command(long_about = RESOLVE_LONG_HELP)]
    Resolve(ResolveArgs),
    /// Report worker, toolchain, coverage, and protocol health.
    Doctor(DoctorArgs),
    /// List outgoing dependencies from a selector.
    Deps(DepsArgs),
    /// List incoming dependencies to a selector.
    Dependents(DependentsArgs),
    /// Explain a deterministic shortest dependency path.
    Why(WhyArgs),
    /// Show reverse dependency impact for a selector, Git changed set or path list.
    Impact(ImpactArgs),
    /// Find dependents of removed code in the base snapshot.
    DeletedImpact(DeletedImpactArgs),
    /// Select tests reached by reverse dependency traversal.
    AffectedTests(AffectedTestsArgs),
    /// Find representative cycles at a graph level.
    Cycles(CyclesArgs),
    /// List unresolved dependency sites.
    Unresolved(UnresolvedArgs),
    /// Run one bounded read-only query against an immutable completed snapshot.
    Query(QueryArgs),
    /// Validate and match an external runtime trace without changing the store.
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommands,
    },
    /// Name, list, or inspect immutable completed snapshots.
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommands,
    },
    /// Compare two immutable completed snapshots by name or stable ID.
    Diff(DiffArgs),
    /// Evaluate architecture policy between two immutable completed snapshots.
    Policy(PolicyArgs),
    /// Summarize snapshot-scoped unused-code and unused-dependency findings.
    #[command(long_about = health_render::HEALTH_LONG_HELP)]
    Health(HealthArgs),
    /// List unused-code or unused-dependency findings for cleanup review.
    #[command(long_about = health_render::CLEANUP_LONG_HELP)]
    Cleanup(CleanupArgs),
    /// Audit changed code against a snapshot pair.
    #[command(long_about = health_render::AUDIT_LONG_HELP)]
    Audit(AuditArgs),
    /// Rank graph hotspots with integer basis-point scores.
    #[command(long_about = health_render::HOTSPOTS_LONG_HELP)]
    Hotspots(HotspotsArgs),
    /// Export the selected scan in a deterministic format.
    Export(ExportArgs),
}

#[derive(Debug, Args)]
pub(crate) struct AgentConfigArgs {
    /// Existing canonical repository directory bound to this server.
    #[arg(long, value_name = "PATH")]
    pub(crate) root: PathBuf,
    /// Checksum-verified native release archive used for this extraction.
    #[arg(long, value_name = "PATH")]
    pub(crate) release_archive: PathBuf,
    /// Exact SHA-256 sidecar published beside the release archive.
    #[arg(long, value_name = "PATH")]
    pub(crate) release_checksum: PathBuf,
    /// Post-publish evidence downloaded from the same official GitHub release.
    #[arg(long, value_name = "PATH")]
    pub(crate) release_evidence: PathBuf,
    /// Independently obtained GitHub asset digest for the post-publish evidence.
    #[arg(long, value_name = "SHA256")]
    pub(crate) trusted_release_evidence_sha256: String,
    /// Extracted release-manifest.json beside the packaged bin/ and libexec/.
    #[arg(long, value_name = "PATH")]
    pub(crate) release_manifest: PathBuf,
    /// Validated target-specific compiler-pack requirement JSON.
    #[arg(long, value_name = "PATH")]
    pub(crate) compiler_pack_requirement: PathBuf,
    /// Agent host configuration syntax to emit on stdout.
    #[arg(long, value_enum)]
    pub(crate) host: AgentHostFormatArg,
    /// Static server capability closure. Defaults to read-only.
    #[arg(long, value_enum, default_value_t = AgentHostProfileArg::Read)]
    pub(crate) profile: AgentHostProfileArg,
    /// Confirm that the selected non-read profile's effects were reviewed.
    #[arg(long)]
    pub(crate) acknowledge_privileged_effects: bool,
    /// Confirm the host will obtain a separate human decision for every project execution.
    #[arg(long)]
    pub(crate) acknowledge_project_exec_human_confirmation: bool,
}

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    #[arg(default_value = ".")]
    pub(crate) path: PathBuf,
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ScanArgs {
    /// Exclude a repository-relative glob. Repeat to add patterns to scan.exclude.
    #[arg(long, value_name = "GLOB")]
    pub(crate) exclude: Vec<String>,
    /// Select rust, go, web, python or a configured Web environment. Repeat to combine.
    #[arg(long, value_name = "PROFILE")]
    pub(crate) profile: Vec<String>,
    #[arg(default_value = ".")]
    pub(crate) path: PathBuf,
    #[arg(long)]
    pub(crate) strict: bool,
    #[arg(long)]
    pub(crate) json: bool,
    /// Fail the CLI gate on policy violations at this severity or above.
    #[arg(long, value_name = "error|warning|info", conflicts_with_all = ["plan", "split_plan"])]
    pub(crate) fail_on: Option<PolicyFailOn>,
    /// Bypass cache lookup and storage for this scan.
    #[arg(long)]
    pub(crate) no_cache: bool,
    /// Discover analysis units and dependencies without launching workers or writing a Store.
    #[arg(long, conflicts_with_all = ["strict", "no_cache"])]
    pub(crate) plan: bool,
    /// Explain how the shipped worker boundaries would execute the discovered units
    /// (ownership vs loader scope, estimates, split reasons, parallelism) without
    /// launching workers or writing a Store.
    #[arg(long, conflicts_with_all = ["strict", "no_cache", "plan"])]
    pub(crate) split_plan: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ResolveArgs {
    /// Select build observation mode. No other resolve mode is available yet.
    #[arg(long, required = true)]
    pub(crate) build: bool,
    #[arg(default_value = ".")]
    pub(crate) path: PathBuf,
    /// Acknowledge that untrusted project code may execute for this invocation.
    #[arg(long)]
    pub(crate) allow_project_code: bool,
    /// Request the exact pinned Rust compiler-precise unit-graph capability.
    #[arg(long)]
    pub(crate) rust_compiler_precise: bool,
    /// Read the release-bound compiler-pack requirement used for this invocation.
    #[arg(
        long,
        value_name = "FILE",
        required_if_eq("rust_compiler_precise", "true"),
        requires = "rust_compiler_precise"
    )]
    pub(crate) compiler_pack_requirement: Option<PathBuf>,
    /// Emit a versioned JSON envelope instead of human-readable status lines.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    #[arg(long)]
    pub(crate) json: bool,
    /// Verify this release-bound compiler-pack requirement for the current host.
    #[arg(long, value_name = "FILE")]
    pub(crate) compiler_pack_requirement: Option<PathBuf>,
    /// Diagnose worker launch policy for this repository root.
    #[arg(long, value_name = "PATH")]
    pub(crate) root: Option<PathBuf>,
    /// Emit the bounded health summary (the default).
    #[arg(long, conflicts_with = "details")]
    pub(crate) summary: bool,
    /// Emit the complete retained attempt payload.
    #[arg(long, conflicts_with = "summary")]
    pub(crate) details: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DepsArgs {
    pub(crate) selector: String,
    #[arg(long)]
    pub(crate) transitive: bool,
    /// Stop traversal after this many visited dependency edges.
    #[arg(long, value_name = "N", conflicts_with = "all")]
    pub(crate) max_traversal: Option<usize>,
    /// Follow only edges of this kind (repeatable), such as imports or
    /// depends_on. Counts cover only the selected edges.
    #[arg(long, value_name = "KIND")]
    pub(crate) edge_kind: Vec<String>,
    /// Follow structural edges (contains, declares, generated_from):
    /// include or exclude. Omitted drops them (exclude), so counts cover
    /// only files that actually depend on each other; with --edge-kind
    /// the listed kinds alone decide. Use include to follow them as well.
    #[arg(long, value_name = "MODE", value_parser = parse_structural_edges)]
    pub(crate) structural_edges: Option<StructuralEdgeSelection>,
    /// Also report symbols: the semantic edges (calls, type_uses, imports
    /// and so on) of the symbols, types and modules the selector file
    /// owns, grouped by the other file, as symbol_rollup. The edge list
    /// itself is unchanged. Not combinable with --transitive.
    #[arg(
            long,
            value_name = "MODE",
            value_parser = parse_rollup,
            conflicts_with = "transitive"
        )]
    pub(crate) rollup: Option<DependencyRollup>,
    #[arg(long, value_name = "PHASE")]
    pub(crate) phase: Vec<String>,
    #[arg(long, value_name = "PROFILE_ID")]
    pub(crate) profile: Vec<String>,
    #[arg(long, value_name = "SESSION_ID")]
    pub(crate) session: Vec<String>,
    #[arg(long, value_name = "ENVIRONMENT")]
    pub(crate) environment: Vec<String>,
    #[arg(long)]
    pub(crate) json: bool,
    #[command(flatten)]
    pub(crate) output: InteractiveOutputArgs,
}

#[derive(Debug, Args)]
pub(crate) struct DependentsArgs {
    pub(crate) selector: String,
    #[arg(long)]
    pub(crate) transitive: bool,
    /// Stop traversal after this many visited dependency edges.
    #[arg(long, value_name = "N", conflicts_with = "all")]
    pub(crate) max_traversal: Option<usize>,
    /// Follow only edges of this kind (repeatable), such as imports or
    /// depends_on. Counts cover only the selected edges.
    #[arg(long, value_name = "KIND")]
    pub(crate) edge_kind: Vec<String>,
    /// Follow structural edges (contains, declares, generated_from):
    /// include or exclude. Omitted drops them (exclude), so counts cover
    /// only files that actually depend on each other; with --edge-kind
    /// the listed kinds alone decide. Use include to follow them as well.
    #[arg(long, value_name = "MODE", value_parser = parse_structural_edges)]
    pub(crate) structural_edges: Option<StructuralEdgeSelection>,
    /// Also report symbols: the semantic edges (calls, type_uses, imports
    /// and so on) of the symbols, types and modules the selector file
    /// owns, grouped by the other file, as symbol_rollup. The edge list
    /// itself is unchanged. Not combinable with --transitive.
    #[arg(
            long,
            value_name = "MODE",
            value_parser = parse_rollup,
            conflicts_with = "transitive"
        )]
    pub(crate) rollup: Option<DependencyRollup>,
    #[arg(long, value_name = "PHASE")]
    pub(crate) phase: Vec<String>,
    #[arg(long, value_name = "PROFILE_ID")]
    pub(crate) profile: Vec<String>,
    #[arg(long, value_name = "SESSION_ID")]
    pub(crate) session: Vec<String>,
    #[arg(long, value_name = "ENVIRONMENT")]
    pub(crate) environment: Vec<String>,
    #[arg(long)]
    pub(crate) json: bool,
    #[command(flatten)]
    pub(crate) output: InteractiveOutputArgs,
}

#[derive(Debug, Args)]
pub(crate) struct WhyArgs {
    pub(crate) from: String,
    pub(crate) to: String,
    /// Stop path exploration after this many visited dependency edges.
    #[arg(long, value_name = "N")]
    pub(crate) max_traversal: Option<usize>,
    #[arg(long, value_name = "PHASE")]
    pub(crate) phase: Vec<String>,
    #[arg(long, value_name = "PROFILE_ID")]
    pub(crate) profile: Vec<String>,
    #[arg(long, value_name = "SESSION_ID")]
    pub(crate) session: Vec<String>,
    #[arg(long, value_name = "ENVIRONMENT")]
    pub(crate) environment: Vec<String>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ImpactArgs {
    /// Return partial results with exit code 0 when --max-nodes or --max-edges stops traversal.
    #[arg(long)]
    pub(crate) allow_partial: bool,
    #[command(flatten)]
    pub(crate) input: ImpactInput,
    #[arg(long)]
    pub(crate) json: bool,
    #[arg(long, value_enum, conflicts_with = "json")]
    pub(crate) format: Option<ImpactFormat>,
}

#[derive(Debug, Args)]
pub(crate) struct AffectedTestsArgs {
    #[command(flatten)]
    pub(crate) input: ImpactInput,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("deletion_source")
    .required(true)
    .args(["changed", "paths_from", "target_scan_id"])))]
pub(crate) struct DeletedImpactArgs {
    /// Completed scan ID, current, snapshot:sha256:... or name:<snapshot name>.
    #[arg(long, value_name = "ID")]
    pub(crate) base_scan_id: String,
    /// Include deletions and rename sources since the Git merge base.
    #[arg(long, value_name = "GIT_REF")]
    pub(crate) changed: Option<String>,
    /// Read deleted paths, one per line (UTF-8, up to 16 MiB, - for stdin).
    #[arg(long, value_name = "FILE")]
    pub(crate) paths_from: Option<PathBuf>,
    /// Compare completed snapshots and check which dependents still exist.
    #[arg(long, value_name = "ID")]
    pub(crate) target_scan_id: Option<String>,
    #[command(flatten)]
    pub(crate) filters: ImpactFilterArgs,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ImpactInput {
    /// Graph node to focus on. Omit it with `--changed` to report the impact
    /// of every changed file at once.
    pub(crate) selector: Option<String>,
    /// Read committed and dirty worktree changes since the merge-base with this Git ref.
    #[arg(long, value_name = "GIT_REF")]
    pub(crate) changed: Option<String>,
    /// Read repository-relative paths, one per line (UTF-8, up to 16 MiB, - for stdin).
    #[arg(long, value_name = "FILE", conflicts_with_all = ["selector", "changed"])]
    pub(crate) paths_from: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) filters: ImpactFilterArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ImpactFilterArgs {
    /// Follow only these edge kinds (repeatable).
    #[arg(long, value_name = "KIND")]
    pub(crate) edge_kind: Vec<String>,
    /// Skip these edge kinds even if included by --edge-kind (repeatable).
    #[arg(long, value_name = "KIND")]
    pub(crate) exclude_edge_kind: Vec<String>,
    /// Limit reverse traversal depth from the selected graph node.
    #[arg(long)]
    pub(crate) depth: Option<usize>,
    /// Traverse edges belonging to one of these exact profile IDs.
    #[arg(long, value_name = "PROFILE_ID")]
    pub(crate) profile: Vec<String>,
    /// Traverse edges whose rendered condition exactly matches one of these values.
    #[arg(long, value_name = "CONDITION")]
    pub(crate) condition: Vec<String>,
    /// Traverse edges in one of these graph phases, including `runtime`.
    #[arg(long, value_name = "PHASE")]
    pub(crate) phase: Vec<String>,
    /// Traverse runtime evidence from one of these imported session IDs.
    #[arg(long, value_name = "SESSION_ID")]
    pub(crate) session: Vec<String>,
    /// Traverse runtime evidence observed in this environment, runtime, or region.
    #[arg(long, value_name = "ENVIRONMENT")]
    pub(crate) environment: Vec<String>,
    /// Limit unique nodes visited during reverse traversal.
    #[arg(long, default_value_t = 10_000)]
    pub(crate) max_nodes: usize,
    /// Limit unique edges visited during reverse traversal.
    #[arg(long, default_value_t = 50_000)]
    pub(crate) max_edges: usize,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ImpactFormat {
    Text,
    Json,
    Markdown,
    Html,
}

#[derive(Debug, Args)]
pub(crate) struct CyclesArgs {
    #[arg(long, value_enum, default_value_t = CycleLevelArg::File)]
    pub(crate) level: CycleLevelArg,
    /// Fail when building the returned cycles visits more dependency
    /// edges than this (default 50000). Finding the strongly connected
    /// components is bounded by a fixed snapshot-wide work limit instead.
    #[arg(long, value_name = "N")]
    pub(crate) max_traversal: Option<usize>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UnresolvedArgs {
    /// Include unresolved sites with one of these exact kinds.
    #[arg(long, value_name = "KIND")]
    pub(crate) kind: Vec<String>,
    /// Fail when one page (`--max-items`), or every match with `--all`,
    /// holds more unresolved sites than this (default 50000).
    #[arg(long, value_name = "N")]
    pub(crate) max_traversal: Option<usize>,
    #[arg(long)]
    pub(crate) json: bool,
    #[command(flatten)]
    pub(crate) output: InteractiveOutputArgs,
}

#[derive(Debug, Args)]
pub(crate) struct QueryArgs {
    /// Supply the complete bounded query as one command-line value.
    #[arg(
        long,
        value_name = "QUERY",
        required_unless_present = "file",
        conflicts_with = "file"
    )]
    pub(crate) query: Option<String>,
    /// Read the bounded query from one confined UTF-8 regular file.
    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "query",
        conflicts_with = "query"
    )]
    pub(crate) file: Option<PathBuf>,
    /// Validate and print the deterministic plan without traversal.
    #[arg(long)]
    pub(crate) explain: bool,
    /// Emit the canonical versioned JSON contract.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DiffArgs {
    pub(crate) from: String,
    pub(crate) to: String,
    #[arg(long)]
    pub(crate) json: bool,
    /// Retain records with one of these node, site, edge, or rename kinds.
    #[arg(long, value_name = "KIND")]
    pub(crate) kind: Vec<String>,
    /// Retain records belonging to one of these exact profile IDs.
    #[arg(long, value_name = "PROFILE_ID")]
    pub(crate) profile: Vec<String>,
    /// Retain edges in one of these phases.
    #[arg(long, value_name = "PHASE")]
    pub(crate) phase: Vec<String>,
    /// Retain sites or edges with one of these resolution statuses.
    #[arg(long, value_name = "STATUS")]
    pub(crate) status: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct PolicyArgs {
    pub(crate) from: String,
    pub(crate) to: String,
    #[arg(long, conflicts_with = "github_annotations")]
    pub(crate) json: bool,
    /// Emit GitHub Actions workflow commands for active violations.
    #[arg(long, conflicts_with = "json")]
    pub(crate) github_annotations: bool,
    /// Fail on active violations at this severity or above (default: error).
    #[arg(long, value_name = "error|warning|info")]
    pub(crate) fail_on: Option<PolicyFailOn>,
    #[arg(long, value_enum, conflicts_with_all = ["json", "github_annotations"])]
    pub(crate) format: Option<PolicyFormat>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum PolicyFormat {
    Text,
    Json,
    Sarif,
    Html,
    Markdown,
}

#[derive(Debug, Args)]
pub(crate) struct HealthArgs {
    #[command(subcommand)]
    pub(crate) command: Option<HealthNested>,
    /// Emit the canonical versioned JSON envelope.
    #[arg(long)]
    pub(crate) json: bool,
    /// Restrict summary counts to these snapshot-scoped kinds.
    #[arg(long, value_name = "KIND")]
    pub(crate) kind: Vec<String>,
    /// Return the findings of completed health ranges when some ranges
    /// could not be analyzed; every finding then carries an
    /// incomplete_coverage blocker and JSON `partial_ranges` is true.
    #[arg(long)]
    pub(crate) allow_partial: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CleanupArgs {
    /// Restrict findings to these snapshot-scoped kinds.
    #[arg(long, value_name = "KIND", required = true)]
    pub(crate) kind: Vec<String>,
    #[arg(long, value_name = "SEVERITY")]
    pub(crate) severity: Vec<String>,
    #[arg(long, value_name = "CONFIDENCE")]
    pub(crate) confidence: Vec<String>,
    /// Baseline file with id, fingerprint, severity, confidence, and resolved records.
    #[arg(long, value_name = "FILE")]
    pub(crate) baseline: Option<PathBuf>,
    #[arg(long, value_name = "SEVERITY")]
    pub(crate) min_severity: Option<String>,
    #[arg(long, value_name = "CONFIDENCE")]
    pub(crate) min_confidence: Option<String>,
    /// Return completed health ranges when some ranges could not be
    /// analyzed (every finding is then demoted to indeterminate and JSON
    /// `partial_ranges` is true).
    #[arg(long)]
    pub(crate) allow_partial: bool,
    #[arg(long)]
    pub(crate) json: bool,
    #[command(flatten)]
    pub(crate) output: InteractiveOutputArgs,
}

#[derive(Debug, Args)]
pub(crate) struct AuditArgs {
    /// Compare request-start HEAD with the merge base of this Git ref.
    #[arg(long, value_name = "GIT_REF")]
    pub(crate) changed: String,
    /// Optional completed snapshot selector used as the before graph.
    #[arg(long, value_name = "SELECTOR")]
    pub(crate) base_snapshot: Option<String>,
    /// SARIF includes the full audit and cannot be paginated.
    #[arg(long, value_enum, conflicts_with = "json")]
    pub(crate) format: Option<AuditFormat>,
    #[arg(long)]
    pub(crate) json: bool,
    #[command(flatten)]
    pub(crate) output: InteractiveOutputArgs,
}

#[derive(Debug, Args)]
pub(crate) struct HotspotsArgs {
    #[arg(long, value_name = "N", default_value_t = MAX_HEALTH_CHURN_COMMITS as u32)]
    pub(crate) churn_commit_limit: u32,
    /// Narrow only the Git churn input to these repository-relative paths
    /// (repeatable). Findings are not removed; use --path-prefix for that.
    #[arg(long, value_name = "PATH")]
    pub(crate) churn_path: Vec<String>,
    /// Return only findings under this repository-relative path at a
    /// directory boundary (repeatable): src/lib matches src/lib/a.ts but
    /// not src/library.ts. Applied after scoring, so scores and IDs are
    /// unchanged.
    #[arg(long, value_name = "PATH")]
    pub(crate) path_prefix: Vec<String>,
    /// Return only findings of this node kind (repeatable): file, module,
    /// symbol, type, or route. Applied after scoring.
    #[arg(long, value_name = "KIND")]
    pub(crate) node_kind: Vec<String>,
    #[arg(long, default_value_t = 2500)]
    pub(crate) weight_fan_in: u32,
    #[arg(long, default_value_t = 1500)]
    pub(crate) weight_fan_out: u32,
    #[arg(long, default_value_t = 2500)]
    pub(crate) weight_reverse_impact: u32,
    #[arg(long, default_value_t = 2000)]
    pub(crate) weight_git_churn: u32,
    #[arg(long, default_value_t = 1500)]
    pub(crate) weight_runtime: u32,
    #[arg(long)]
    pub(crate) json: bool,
    #[command(flatten)]
    pub(crate) output: InteractiveOutputArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    #[arg(long, value_enum)]
    pub(crate) format: ExportFormatArg,
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    #[arg(long, value_name = "PHASE")]
    pub(crate) phase: Vec<String>,
    #[arg(long, value_name = "PROFILE_ID")]
    pub(crate) profile: Vec<String>,
    #[arg(long, value_name = "SESSION_ID")]
    pub(crate) session: Vec<String>,
    #[arg(long, value_name = "ENVIRONMENT")]
    pub(crate) environment: Vec<String>,
    /// Fail when the exported graph has more nodes than this
    /// (default 50000, at most 1000000).
    #[arg(long, value_name = "N")]
    pub(crate) max_nodes: Option<usize>,
    /// Fail when the exported graph has more edges than this
    /// (default 100000, at most 1000000).
    #[arg(long, value_name = "N")]
    pub(crate) max_edges: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum McpCommands {
    /// Download verified artifacts, create a safe snapshot, and install the scoped host entry.
    Setup {
        #[arg(long, value_enum)]
        host: McpHostArg,
        #[arg(long, value_enum, default_value = "project")]
        scope: McpScopeArg,
        #[arg(long, value_name = "PATH", default_value = ".")]
        root: PathBuf,
    },
    /// Verify artifacts, Store binding, snapshot, scoped host entry, and MCP connectivity.
    Status {
        #[arg(long, value_enum)]
        host: McpHostArg,
        #[arg(long, value_enum, default_value = "project")]
        scope: McpScopeArg,
        #[arg(long, value_name = "PATH", default_value = ".")]
        root: PathBuf,
    },
    /// Reconcile this repository with the invoking CLI version and refresh its safe snapshot.
    Update {
        #[arg(long, value_enum)]
        host: McpHostArg,
        #[arg(long, value_enum, default_value = "project")]
        scope: McpScopeArg,
        #[arg(long, value_name = "PATH", default_value = ".")]
        root: PathBuf,
    },
    /// Remove the scoped host entry and unused repository state while retaining shared artifacts.
    Uninstall {
        #[arg(long, value_enum)]
        host: McpHostArg,
        #[arg(long, value_enum, default_value = "project")]
        scope: McpScopeArg,
        #[arg(long, value_name = "PATH", default_value = ".")]
        root: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DaemonCommands {
    /// Run the watcher daemon in the foreground until stopped or interrupted.
    Start {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show the last status published by the repository daemon.
    Status {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Ask a foreground repository daemon to stop and wait for cleanup.
    Stop {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum StoreCommands {
    /// Inspect and collect orphaned per-repository default stores under repositories/.
    Gc {
        /// Report candidate orphan stores without deleting anything.
        #[arg(long)]
        dry_run: bool,
        /// Minimum age in days before non-ephemeral orphan stores are deleted.
        #[arg(long, value_name = "DAYS", default_value_t = DEFAULT_ORPHAN_GRACE_DAYS)]
        grace_days: u64,
        /// Minimum age in days before ephemeral temp orphan stores are deleted.
        #[arg(long, value_name = "DAYS", default_value_t = DEFAULT_EPHEMERAL_TEMP_GRACE_DAYS)]
        temp_grace_days: u64,
        /// Also delete orphaned stores that contain named snapshots.
        #[arg(long)]
        include_named: bool,
        /// Also delete orphaned stores that contain runtime observation sessions.
        #[arg(long)]
        include_runtime: bool,
        /// Also delete orphaned stores whose root lies under an unmounted external volume.
        #[arg(long)]
        allow_unmounted: bool,
        /// Emit a structured JSON report.
        #[arg(long)]
        json: bool,
    },
    /// Prune old unnamed completed snapshots and reclaim SQLite space in a single store.
    Prune {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Keep at most this many recent unnamed completed snapshots (defaults to repository config).
        #[arg(long, value_name = "N")]
        keep_anonymous: Option<usize>,
        /// Keep unreferenced failed or cancelled attempts instead of pruning them.
        #[arg(long)]
        keep_failed_attempts: bool,
        /// Also prune old unnamed snapshots that reference imported runtime sessions.
        #[arg(long)]
        include_runtime: bool,
        /// Report what would be pruned without modifying the store.
        #[arg(long)]
        dry_run: bool,
        /// Skip SQLite VACUUM compaction after pruning.
        #[arg(long)]
        no_vacuum: bool,
        /// Emit a structured JSON report.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum McpHostArg {
    Codex,
    #[value(alias = "claude-code")]
    Claude,
    Cursor,
    Grok,
    #[value(alias = "agy")]
    Antigravity,
}

impl From<McpHostArg> for McpHost {
    fn from(value: McpHostArg) -> Self {
        match value {
            McpHostArg::Codex => Self::Codex,
            McpHostArg::Claude => Self::Claude,
            McpHostArg::Cursor => Self::Cursor,
            McpHostArg::Grok => Self::Grok,
            McpHostArg::Antigravity => Self::Antigravity,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum McpScopeArg {
    Project,
    User,
}

impl From<McpScopeArg> for McpScope {
    fn from(value: McpScopeArg) -> Self {
        match value {
            McpScopeArg::Project => Self::Project,
            McpScopeArg::User => Self::User,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProfileCommands {
    /// Explain the deterministic profile plan for a repository.
    Plan {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Override the repository-size profile cap while retaining every baseline.
        #[arg(long, value_name = "N", conflicts_with = "profiles_file")]
        profile_budget: Option<u32>,
        /// Replace automatic selection with one strict, bounded versioned JSON file.
        #[arg(long, value_name = "FILE", conflicts_with = "profile_budget")]
        profiles_file: Option<PathBuf>,
        /// Emit the canonical versioned JSON plan and migration diagnostic.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum SnapshotCommands {
    /// Attach an immutable human-readable name to a completed snapshot.
    Create {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// List named completed snapshots in canonical name order.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a completed snapshot by name, stable ID, or `current`.
    Show {
        selector: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum HealthNested {
    /// Audit changed code against a snapshot pair.
    #[command(long_about = health_render::AUDIT_LONG_HELP)]
    Audit(AuditArgs),
    /// List snapshot-scoped health findings.
    List {
        #[arg(long, value_name = "KIND")]
        kind: Vec<String>,
        #[arg(long, value_name = "SEVERITY")]
        severity: Vec<String>,
        #[arg(long, value_name = "CONFIDENCE")]
        confidence: Vec<String>,
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        #[arg(long, value_name = "SEVERITY")]
        min_severity: Option<String>,
        #[arg(long, value_name = "CONFIDENCE")]
        min_confidence: Option<String>,
        /// Return completed health ranges when some ranges could not be
        /// analyzed (every finding is then demoted to indeterminate and JSON
        /// `partial_ranges` is true).
        #[arg(long)]
        allow_partial: bool,
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        output: InteractiveOutputArgs,
    },
    /// Explain one snapshot-scoped finding by stable ID.
    Show {
        finding_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuntimeCommands {
    /// Validate a versioned trace and match its locators to the selected snapshot.
    Validate {
        /// Supply the complete runtime trace JSON as one command-line value.
        #[arg(
            long,
            value_name = "TRACE",
            required_unless_present = "file",
            conflicts_with = "file"
        )]
        trace: Option<String>,
        /// Read the runtime trace from one confined repository-relative regular file.
        #[arg(
            long,
            value_name = "FILE",
            required_unless_present = "trace",
            conflicts_with = "trace"
        )]
        file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Atomically union a validated trace into a new immutable snapshot.
    Import {
        /// Read the runtime trace from one confined repository-relative regular file.
        #[arg(
            value_name = "TRACE_FILE",
            required_unless_present = "trace",
            conflicts_with = "trace"
        )]
        trace_file: Option<PathBuf>,
        /// Supply the complete bounded runtime trace JSON inline.
        #[arg(
            long,
            value_name = "TRACE",
            required_unless_present = "trace_file",
            conflicts_with = "trace_file"
        )]
        trace: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

/// Compile-time coverage bridge from the real clap command tree to the MCP catalog.
///
/// The absence of wildcard arms is intentional: adding a CLI leaf command without assigning its
/// catalog action fails compilation. The catalog has a separate const assertion that every
/// `CliAction` is mapped by at least one tool.
#[allow(dead_code)]
pub(crate) fn catalog_action_for_command(command: &Commands) -> Option<CliAction> {
    match command {
        Commands::Mcp { .. } => None,
        Commands::Store { .. } => None,
        Commands::AgentConfig(_) => None,
        Commands::Init(_) => Some(CliAction::Init),
        Commands::Scan(_) => Some(CliAction::Scan),
        Commands::Profiles { command } => match command {
            ProfileCommands::Plan { .. } => Some(CliAction::ProfilesPlan),
        },
        Commands::Daemon { command } => match command {
            DaemonCommands::Start { .. } => Some(CliAction::DaemonStart),
            DaemonCommands::Status { .. } => Some(CliAction::DaemonStatus),
            DaemonCommands::Stop { .. } => Some(CliAction::DaemonStop),
        },
        Commands::Resolve(_) => Some(CliAction::ResolveBuild),
        Commands::Doctor(_) => Some(CliAction::Doctor),
        Commands::Deps(_) => Some(CliAction::Deps),
        Commands::Dependents(_) => Some(CliAction::Dependents),
        Commands::Why(_) => Some(CliAction::Why),
        Commands::Impact(_) => Some(CliAction::Impact),
        // この二つの照会には、まだ対応する MCP アクションがない。
        Commands::DeletedImpact(_) | Commands::AffectedTests(_) => None,
        Commands::Cycles(_) => Some(CliAction::Cycles),
        Commands::Unresolved(_) => Some(CliAction::Unresolved),
        Commands::Query(_) => Some(CliAction::Query),
        Commands::Runtime { command } => match command {
            RuntimeCommands::Validate { .. } => Some(CliAction::RuntimeValidate),
            RuntimeCommands::Import { .. } => Some(CliAction::RuntimeImport),
        },
        Commands::Snapshot { command } => match command {
            SnapshotCommands::Create { .. } => Some(CliAction::SnapshotCreate),
            SnapshotCommands::List { .. } => Some(CliAction::SnapshotList),
            SnapshotCommands::Show { .. } => Some(CliAction::SnapshotShow),
        },
        Commands::Diff(_) => Some(CliAction::Diff),
        Commands::Policy(_) => Some(CliAction::Policy),
        Commands::Export(_) => Some(CliAction::Export),
        Commands::Health(HealthArgs { command, .. }) => match command {
            None => Some(CliAction::HealthSummary),
            Some(HealthNested::Audit(_)) => Some(CliAction::Audit),
            Some(HealthNested::List { .. }) => Some(CliAction::HealthFindings),
            Some(HealthNested::Show { .. }) => Some(CliAction::HealthFindingGet),
        },
        Commands::Cleanup(_) => Some(CliAction::HealthFindings),
        Commands::Audit(_) => Some(CliAction::Audit),
        Commands::Hotspots(_) => Some(CliAction::Hotspots),
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AgentHostFormatArg {
    Codex,
    #[value(name = "claude-desktop")]
    ClaudeDesktop,
    #[value(name = "vscode")]
    VsCode,
}

impl From<AgentHostFormatArg> for depgraph_agent_contract::AgentHostFormat {
    fn from(value: AgentHostFormatArg) -> Self {
        match value {
            AgentHostFormatArg::Codex => Self::Codex,
            AgentHostFormatArg::ClaudeDesktop => Self::ClaudeDesktop,
            AgentHostFormatArg::VsCode => Self::VsCode,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AgentHostProfileArg {
    Read,
    StoreWrite,
    RepositoryWrite,
    DaemonControl,
    ProjectExec,
    Full,
}

impl From<AgentHostProfileArg> for depgraph_agent_contract::AgentHostCapabilityProfile {
    fn from(value: AgentHostProfileArg) -> Self {
        match value {
            AgentHostProfileArg::Read => Self::Read,
            AgentHostProfileArg::StoreWrite => Self::StoreWrite,
            AgentHostProfileArg::RepositoryWrite => Self::RepositoryWrite,
            AgentHostProfileArg::DaemonControl => Self::DaemonControl,
            AgentHostProfileArg::ProjectExec => Self::ProjectExec,
            AgentHostProfileArg::Full => Self::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CycleLevelArg {
    Package,
    File,
    Symbol,
    Type,
    Route,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AuditFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ExportFormatArg {
    Json,
    Dot,
    Mermaid,
    Graphml,
}

fn parse_structural_edges(value: &str) -> std::result::Result<StructuralEdgeSelection, String> {
    StructuralEdgeSelection::parse(value)
        .ok_or_else(|| format!("expected include or exclude, got {value:?}"))
}

fn parse_rollup(value: &str) -> std::result::Result<DependencyRollup, String> {
    DependencyRollup::parse(value).ok_or_else(|| format!("expected symbols, got {value:?}"))
}
