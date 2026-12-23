use crate::analysis_commands::{
    require_build_consent, require_compiler_precise_consent, requires_build_attempt,
};
use crate::cli_args::{Cli, catalog_action_for_command};
use crate::error::{error_exit_code, error_hint};
use crate::health_commands::hotspots_page_context;
use crate::host_commands::agent_doctor_worker_lines;
use anyhow::{Context, Result};
use depgraph_agent_contract::{ALL_CLI_ACTIONS, CliAction, ToolCatalog};
use depgraph_core::BuildOutcomeKind;
use depgraph_core::service::{DepgraphCapability, DepgraphCapabilitySet};
use std::io::Write;
use std::path::Path;

fn write_file_atomically(
    path: &Path,
    write_contents: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let destination_permissions = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!(
                "refusing to atomically replace symlinked output {}",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_file() => {
            anyhow::bail!("output path is not a regular file: {}", path.display())
        }
        Ok(metadata) if metadata.permissions().readonly() => {
            anyhow::bail!("output file is read-only: {}", path.display())
        }
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect output {}", path.display()));
        }
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut builder = tempfile::Builder::new();
    builder.prefix(".depgraph-export-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o666));
    }
    let mut temporary = builder.tempfile_in(parent).with_context(|| {
        format!(
            "failed to create temporary output beside {}",
            path.display()
        )
    })?;
    if let Some(permissions) = destination_permissions {
        temporary
            .as_file()
            .set_permissions(permissions)
            .with_context(|| {
                format!(
                    "failed to preserve permissions for temporary output beside {}",
                    path.display()
                )
            })?;
    }
    {
        let mut writer = std::io::BufWriter::new(temporary.as_file_mut());
        write_contents(&mut writer)?;
        writer
            .flush()
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    temporary
        .persist(path)
        .map(|_| ())
        .map_err(|error| error.error)
        .with_context(|| format!("failed to replace {}", path.display()))
}

fn inspect_runtime_trace_input(path: &Path) -> Result<std::fs::Metadata> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata),
        Err(error) => Err(runtime_trace_metadata_error(error)),
    }
}

fn runtime_trace_metadata_error(error: std::io::Error) -> anyhow::Error {
    if error.kind() == std::io::ErrorKind::NotFound {
        anyhow::Error::new(error).context("runtime trace input was not found")
    } else {
        anyhow::Error::new(error).context("failed to inspect runtime trace input")
    }
}

#[test]
fn error_hints_name_the_option_that_widens_a_bound_or_the_alternative() {
    use depgraph_core::service::{DepgraphResourceLimit, DepgraphServiceError};
    let hint = |error: DepgraphServiceError| {
        error_hint(&anyhow::Error::new(error).context("while running the command"))
    };
    let limit = |limit, maximum, observed| {
        hint(DepgraphServiceError::resource_limit(
            limit, maximum, observed,
        ))
    };
    assert_eq!(
        limit(DepgraphResourceLimit::MaxTraversal, 50_000, Some(61_234)).as_deref(),
        Some("rerun with --max-traversal 61234 or more (accepted 1..=1000000)")
    );
    assert_eq!(
        limit(DepgraphResourceLimit::MaxTraversal, 50_000, None).as_deref(),
        Some("rerun with a larger --max-traversal (accepted 1..=1000000)")
    );
    assert_eq!(
        limit(DepgraphResourceLimit::ExportNodes, 50_000, Some(1_200_000)).as_deref(),
        Some(
            "this request needs --max-nodes 1200000, above the largest accepted value 1000000; narrow the request instead"
        )
    );
    for observed in [Some(1_000_000), None] {
        assert_eq!(
            limit(DepgraphResourceLimit::MaxTraversal, 1_000_000, observed).as_deref(),
            Some(
                "--max-traversal is already at the largest accepted value 1000000; narrow the request instead"
            ),
            "{observed:?}"
        );
    }
    assert_eq!(
        limit(DepgraphResourceLimit::ImpactEdges, 10, Some(10)).as_deref(),
        Some("rerun with a larger --max-edges (accepted 1..=1000000)")
    );
    assert!(
        limit(DepgraphResourceLimit::OutputBytes, 1, Some(2))
            .is_some_and(|hint| hint.contains("--phase or --profile"))
    );
    assert!(
        hint(DepgraphServiceError::InlineExportTooLarge { maximum: 1 })
            .is_some_and(|hint| hint.contains("--output <PATH>"))
    );
    assert_eq!(
        limit(DepgraphResourceLimit::PreprocessingWorkItems, 1, None),
        None
    );
    assert_eq!(hint(DepgraphServiceError::InvalidInput), None);
}

#[test]
fn issue_569_human_doctor_names_worker_route_reason_and_scan_impact() {
    let report = serde_json::json!({
        "workers": [
            {
                "adapter": "rust",
                "available": true,
                "integrity": "verified",
                "root_launch_allowed": true,
                "resolution": "release-manifest",
                "artifact": "libexec/depgraph-rust-worker",
                "scan_impact": "worker-used",
                "diagnostic": "ready",
                "remediation": "no action is needed"
            },
            {
                "adapter": "web",
                "available": false,
                "integrity": "verified",
                "root_launch_allowed": true,
                "resolution": "release-manifest",
                "runtime_requirement": "Node.js >=24.0.0",
                "unavailable_reason": "runtime-requirement-unmet",
                "scan_impact": "adapter-units-fail",
                "diagnostic": "node is too old",
                "remediation": "put Node.js 24 first on PATH"
            }
        ]
    });
    let lines = agent_doctor_worker_lines(&report);
    assert_eq!(
        lines,
        vec![
            "worker rust: available; located via release-manifest libexec/depgraph-rust-worker; integrity verified; root launch allowed",
            "worker rust scan impact: worker-used; ready",
            "worker web: unavailable (runtime-requirement-unmet); located via release-manifest; integrity verified; root launch allowed",
            "worker web runtime: Node.js >=24.0.0",
            "worker web scan impact: adapter-units-fail; node is too old",
            "worker web action: put Node.js 24 first on PATH",
        ]
    );
}

#[test]
fn issue_543_hotspots_page_context_keeps_legacy_keys_without_result_filter() {
    use depgraph_core::DEFAULT_HOTSPOT_WEIGHTS;
    use depgraph_core::service::{HealthHotspotsRequest, MAX_HEALTH_CHURN_COMMITS};

    let unfiltered = HealthHotspotsRequest::try_new(
        MAX_HEALTH_CHURN_COMMITS,
        Vec::new(),
        DEFAULT_HOTSPOT_WEIGHTS,
    )
    .unwrap();
    assert_eq!(
        hotspots_page_context(&unfiltered, "digest"),
        serde_json::json!({
            "collection_digest": "digest",
            "churn_commit_limit": MAX_HEALTH_CHURN_COMMITS,
            "churn_path_filter": [],
            "weights": DEFAULT_HOTSPOT_WEIGHTS.as_map(),
        })
    );
    let filtered = unfiltered
        .with_result_filter(vec!["src/lib".to_owned()], vec!["file".to_owned()])
        .unwrap();
    let context = hotspots_page_context(&filtered, "digest");
    assert_eq!(context["path_prefixes"], serde_json::json!(["src/lib"]));
    assert_eq!(context["node_kinds"], serde_json::json!(["file"]));
}

#[test]
fn issue_317_every_real_clap_leaf_maps_once_to_the_static_mcp_catalog() {
    let cases: &[(&[&str], CliAction)] = &[
        (&["depgraph", "init"], CliAction::Init),
        (&["depgraph", "scan"], CliAction::Scan),
        (&["depgraph", "profiles", "plan"], CliAction::ProfilesPlan),
        (&["depgraph", "daemon", "start"], CliAction::DaemonStart),
        (&["depgraph", "daemon", "status"], CliAction::DaemonStatus),
        (&["depgraph", "daemon", "stop"], CliAction::DaemonStop),
        (&["depgraph", "resolve", "--build"], CliAction::ResolveBuild),
        (&["depgraph", "doctor"], CliAction::Doctor),
        (&["depgraph", "deps", "id:fixture"], CliAction::Deps),
        (
            &["depgraph", "dependents", "id:fixture"],
            CliAction::Dependents,
        ),
        (&["depgraph", "why", "id:from", "id:to"], CliAction::Why),
        (&["depgraph", "impact", "id:fixture"], CliAction::Impact),
        (&["depgraph", "cycles"], CliAction::Cycles),
        (&["depgraph", "unresolved"], CliAction::Unresolved),
        (
            &[
                "depgraph",
                "query",
                "--query",
                "MATCH (node) RETURN node.id LIMIT 1",
            ],
            CliAction::Query,
        ),
        (
            &["depgraph", "runtime", "validate", "--trace", "{}"],
            CliAction::RuntimeValidate,
        ),
        (
            &["depgraph", "runtime", "import", "--trace", "{}"],
            CliAction::RuntimeImport,
        ),
        (
            &["depgraph", "snapshot", "create", "baseline"],
            CliAction::SnapshotCreate,
        ),
        (&["depgraph", "snapshot", "list"], CliAction::SnapshotList),
        (
            &["depgraph", "snapshot", "show", "current"],
            CliAction::SnapshotShow,
        ),
        (
            &["depgraph", "diff", "baseline", "current"],
            CliAction::Diff,
        ),
        (
            &["depgraph", "policy", "baseline", "current"],
            CliAction::Policy,
        ),
        (
            &["depgraph", "export", "--format", "json"],
            CliAction::Export,
        ),
        (&["depgraph", "health"], CliAction::HealthSummary),
        (&["depgraph", "health", "list"], CliAction::HealthFindings),
        (
            &[
                "depgraph",
                "health",
                "show",
                "finding:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
            CliAction::HealthFindingGet,
        ),
        (
            &["depgraph", "audit", "--changed", "HEAD"],
            CliAction::Audit,
        ),
        (&["depgraph", "hotspots"], CliAction::Hotspots),
    ];

    let mut parsed_actions = cases
        .iter()
        .map(|(arguments, expected)| {
            let parsed = <Cli as clap::Parser>::try_parse_from(*arguments)
                .unwrap_or_else(|error| panic!("failed to parse {arguments:?}: {error}"));
            let action = catalog_action_for_command(&parsed.command).unwrap_or_else(|| {
                panic!("repository action unexpectedly excluded: {arguments:?}")
            });
            assert_eq!(action, *expected, "{arguments:?}");
            action
        })
        .collect::<Vec<_>>();
    parsed_actions.sort_unstable();

    let cleanup =
        <Cli as clap::Parser>::try_parse_from(["depgraph", "cleanup", "--kind", "unused-file"])
            .expect("cleanup parses");
    assert_eq!(
        catalog_action_for_command(&cleanup.command),
        Some(CliAction::HealthFindings)
    );

    let mut expected_actions = ALL_CLI_ACTIONS.to_vec();
    expected_actions.sort_unstable();
    assert_eq!(parsed_actions, expected_actions);

    let control_plane = <Cli as clap::Parser>::try_parse_from([
        "depgraph",
        "agent-config",
        "--root",
        "/repository",
        "--release-archive",
        "/release.tar.gz",
        "--release-checksum",
        "/release.tar.gz.sha256",
        "--release-evidence",
        "/release-post-publish-evidence.json",
        "--trusted-release-evidence-sha256",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "--release-manifest",
        "/release/release-manifest.json",
        "--compiler-pack-requirement",
        "/compiler-pack.requirement.json",
        "--host",
        "codex",
        "--store",
        "/state/depgraph.sqlite",
    ])
    .expect("Agent host control-plane command parses");
    assert_eq!(catalog_action_for_command(&control_plane.command), None);

    for arguments in [
        ["depgraph", "mcp", "setup", "--host", "codex"].as_slice(),
        ["depgraph", "mcp", "status", "--host", "codex"].as_slice(),
        ["depgraph", "mcp", "update", "--host", "codex"].as_slice(),
        ["depgraph", "mcp", "uninstall", "--host", "codex"].as_slice(),
        ["depgraph", "store", "gc", "--dry-run"].as_slice(),
        ["depgraph", "store", "prune", "--dry-run"].as_slice(),
    ] {
        let control_plane = <Cli as clap::Parser>::try_parse_from(arguments)
            .expect("local control-plane command parses");
        assert_eq!(catalog_action_for_command(&control_plane.command), None);
    }

    let capabilities = DepgraphCapabilitySet::try_new([
        DepgraphCapability::Read,
        DepgraphCapability::StoreWrite,
        DepgraphCapability::RepositoryWrite,
        DepgraphCapability::DaemonControl,
        DepgraphCapability::ProjectExec,
    ])
    .unwrap();
    let catalog = ToolCatalog::for_capabilities(&capabilities).unwrap();
    for action in expected_actions {
        let mapped_tools = catalog
            .tools()
            .iter()
            .filter(|tool| tool.cli_actions().contains(&action))
            .map(|tool| tool.name())
            .collect::<Vec<_>>();
        assert_eq!(
            mapped_tools.len(),
            1,
            "CLI action {} must map to exactly one static MCP tool, got {mapped_tools:?}",
            action.stable_id()
        );
    }
}

#[test]
fn classifies_cli_errors_without_hiding_internal_failures_as_usage() {
    assert_eq!(
        error_exit_code(&anyhow::anyhow!("selector is ambiguous")),
        2
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!(
            "policy selector rule source must resolve to exactly one node"
        )),
        2
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!("unsupported config schema_version 2")),
        2
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!("diff kind filter must not be empty")),
        2
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!(
            "impact max-nodes must be greater than zero"
        )),
        2
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!(
            "interactive query cursor does not match this snapshot and query"
        )),
        2
    );
    assert_eq!(error_exit_code(&anyhow::anyhow!("Git ref is invalid")), 2);
    assert_eq!(
        error_exit_code(&anyhow::anyhow!(
            "--store cannot be combined with `depgraph store gc`"
        )),
        2
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!("security policy violation")),
        4
    );
    assert_eq!(
        error_exit_code(&anyhow::anyhow!("database disk image is malformed")),
        3
    );
    assert_eq!(error_exit_code(&anyhow::anyhow!("build child failed")), 3);
}

#[test]
fn build_consent_is_an_explicit_per_invocation_gate() {
    let error = require_build_consent(false).unwrap_err();
    assert_eq!(error_exit_code(&error), 4);
    assert!(format!("{error:#}").contains("--allow-project-code"));
    require_build_consent(true).expect("the explicit CLI flag grants consent");
}

#[test]
fn compiler_precise_consent_requires_all_three_invocation_flags() {
    for flags in [
        (false, false, false),
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let error = require_compiler_precise_consent(flags.0, flags.1, flags.2).unwrap_err();
        assert_eq!(error_exit_code(&error), 4);
        let message = error.to_string();
        assert!(message.contains("--build"));
        assert!(message.contains("--allow-project-code"));
        assert!(message.contains("--rust-compiler-precise"));
    }
    require_compiler_precise_consent(true, true, true)
        .expect("all three explicit flags grant compiler-precise consent");
}

#[test]
fn completed_compiler_promotion_opens_only_the_required_delta_attempt() {
    assert!(requires_build_attempt(
        &BuildOutcomeKind::Completed,
        true,
        true,
        true
    ));
    assert!(!requires_build_attempt(
        &BuildOutcomeKind::Completed,
        false,
        true,
        true
    ));
    assert!(!requires_build_attempt(
        &BuildOutcomeKind::Completed,
        false,
        false,
        true
    ));
    assert!(requires_build_attempt(
        &BuildOutcomeKind::Completed,
        false,
        false,
        false
    ));
    for outcome in [
        BuildOutcomeKind::Failed,
        BuildOutcomeKind::TimedOut,
        BuildOutcomeKind::Cancelled,
        BuildOutcomeKind::SecurityFailed,
    ] {
        assert!(requires_build_attempt(&outcome, false, false, false));
    }
}

#[test]
fn runtime_trace_metadata_distinguishes_missing_input() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.json");
    let error = inspect_runtime_trace_input(&missing).unwrap_err();
    assert!(error.to_string().contains("was not found"));

    let denied = runtime_trace_metadata_error(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "fixture denial",
    ));
    assert!(denied.to_string().contains("failed to inspect"));
    assert!(!denied.to_string().contains("was not found"));
}

#[test]
fn atomic_output_replaces_only_after_the_writer_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("graph.graphml");
    std::fs::write(&output, b"previous graph").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    let error = write_file_atomically(&output, |writer| {
        writer.write_all(b"partial graph")?;
        anyhow::bail!("simulated GraphML failure")
    })
    .unwrap_err();
    assert!(error.to_string().contains("simulated GraphML failure"));
    assert_eq!(std::fs::read(&output).unwrap(), b"previous graph");

    write_file_atomically(&output, |writer| {
        writer.write_all(b"complete graph")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), b"complete graph");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}
