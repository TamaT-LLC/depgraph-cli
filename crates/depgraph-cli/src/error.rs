use depgraph_core::service::{DepgraphResourceLimit, DepgraphServiceError};
use depgraph_core::{BoundedQueryExecutionError, QueryDiagnostic, QueryFailureClass};

#[derive(Debug)]
pub(crate) struct QuerySnapshotUnavailable;

impl std::fmt::Display for QuerySnapshotUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "query_snapshot_unavailable: the selected scan has no immutable completed snapshot",
        )
    }
}

impl std::error::Error for QuerySnapshotUnavailable {}

/// The CLI option that widens a service bound the request hit, or the
/// alternative when no option does.
pub(crate) fn error_hint(error: &anyhow::Error) -> Option<String> {
    let service_error = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<DepgraphServiceError>())?;
    match service_error {
        DepgraphServiceError::ResourceLimitExceeded {
            limit,
            maximum,
            observed,
        } => {
            let option = match limit {
                DepgraphResourceLimit::MaxTraversal => "--max-traversal",
                DepgraphResourceLimit::ImpactNodes | DepgraphResourceLimit::ExportNodes => {
                    "--max-nodes"
                }
                DepgraphResourceLimit::ImpactEdges | DepgraphResourceLimit::ExportEdges => {
                    "--max-edges"
                }
                // No option raises the export byte bound.
                DepgraphResourceLimit::OutputBytes => {
                    return Some(
                        "narrow the export with --phase or --profile, or choose a more compact --format such as dot"
                            .to_owned(),
                    );
                }
                _ => return None,
            };
            // Every CLI option above accepts 1..=1000000.
            let ceiling = depgraph_core::MAX_INTERACTIVE_QUERY_TRAVERSAL as u64;
            Some(match observed {
                Some(observed) if *observed > ceiling => format!(
                    "this request needs {option} {observed}, above the largest accepted value {ceiling}; narrow the request instead"
                ),
                // `deps --all` and an option already at its ceiling cannot
                // be widened.
                _ if *maximum >= ceiling => format!(
                    "{option} is already at the largest accepted value {ceiling}; narrow the request instead"
                ),
                Some(observed) if observed > maximum => {
                    format!("rerun with {option} {observed} or more (accepted 1..={ceiling})")
                }
                _ => format!("rerun with a larger {option} (accepted 1..={ceiling})"),
            })
        }
        DepgraphServiceError::InlineExportTooLarge { .. } => Some(
            "write the export to a file with --output <PATH>, which accepts up to 512 MiB"
                .to_owned(),
        ),
        _ => None,
    }
}

pub(crate) fn error_exit_code(error: &anyhow::Error) -> u8 {
    if let Some(service_error) = error.downcast_ref::<DepgraphServiceError>() {
        if matches!(service_error, DepgraphServiceError::QueryRejected) {
            return 1;
        }
        if matches!(
            service_error,
            DepgraphServiceError::BoundedQueryInput { diagnostic }
                if diagnostic.class == QueryFailureClass::Security
        ) {
            return 4;
        }
        if matches!(
            service_error,
            DepgraphServiceError::ProfilePlanSecurity { .. }
        ) {
            return 4;
        }
        if matches!(
            service_error.category(),
            depgraph_core::service::DepgraphServiceErrorCategory::Input
                | depgraph_core::service::DepgraphServiceErrorCategory::NotFound
        ) {
            return 2;
        }
    }
    if let Some(diagnostic) = error.downcast_ref::<QueryDiagnostic>() {
        return if diagnostic.class == QueryFailureClass::Security {
            4
        } else {
            2
        };
    }
    if let Some(error) = error.downcast_ref::<BoundedQueryExecutionError>() {
        return if matches!(
            error.code,
            "query_execution_resource_exhausted"
                | "query_execution_deadline_exceeded"
                | "query_execution_cancelled"
                | "query_plan_not_admitted"
        ) {
            1
        } else {
            3
        };
    }
    let message = format!("{error:#}").to_ascii_lowercase();
    if message.contains("security policy")
        || message.contains("project code execution")
        || message.contains("unsafe explicit profiles file")
    {
        return 4;
    }
    if (message.contains("scan ") && message.contains(" was not found"))
        || (message.contains("completed snapshot") && message.contains(" was not found"))
        || (message.contains("diff ") && message.contains(" filter must"))
        || (message.contains("impact ")
            && (message.contains(" filter must") || message.contains("must be greater")))
        || message.contains("interactive query")
        || message.contains("git ref")
        || [
            "selector",
            "snapshot name",
            "no current completed snapshot",
            "has no completed snapshot",
            ".depgraph.toml",
            "config schema_version",
            "does not exist",
            "is not a directory",
            "already exists; use --force",
            "scan id must not be empty",
            "no matching scan is available",
            "daemon status",
            "runtime trace",
            "profile-budget",
            "explicit profiles",
            "cannot be combined with",
        ]
        .iter()
        .any(|needle| message.contains(needle))
    {
        return 2;
    }
    3
}
