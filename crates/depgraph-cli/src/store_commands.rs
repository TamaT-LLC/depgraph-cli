use crate::cli_args::StoreCommands;
use crate::service::canonical_directory;
use anyhow::Result;
use depgraph_core::{
    StoreGcOptions, StoreGcReport, StoreGcStatus, collect_orphan_stores, default_store_path,
    prune_single_store,
};
use depgraph_store::{RetentionVacuumMode, SnapshotRetentionOptions};
use std::path::{Path, PathBuf};

pub(crate) fn store(
    command: StoreCommands,
    store: Option<PathBuf>,
    scan_id: Option<String>,
) -> Result<u8> {
    match command {
        StoreCommands::Gc {
            dry_run,
            grace_days,
            temp_grace_days,
            include_named,
            include_runtime,
            allow_unmounted,
            json,
        } => {
            if store.is_some() {
                anyhow::bail!("--store cannot be combined with `depgraph store gc`");
            }
            if scan_id.is_some() {
                anyhow::bail!("--scan-id cannot be combined with `depgraph store gc`");
            }
            let report = collect_orphan_stores(&StoreGcOptions {
                dry_run,
                grace_days,
                temp_grace_days,
                include_named,
                include_runtime,
                allow_unmounted,
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": "1.0",
                        "command": "store.gc",
                        "data": report,
                    }))?
                );
            } else {
                print_store_gc_human(&report);
            }
            Ok(0)
        }
        StoreCommands::Prune {
            path,
            keep_anonymous,
            keep_failed_attempts,
            include_runtime,
            dry_run,
            no_vacuum,
            json,
        } => {
            if scan_id.is_some() {
                anyhow::bail!("--scan-id cannot be combined with `depgraph store prune`");
            }
            let store_path = if let Some(explicit_store) = store {
                std::path::absolute(explicit_store)?
            } else {
                let root = canonical_directory(path.clone())?;
                default_store_path(&root)?
            };
            let keep_recent_anonymous = match keep_anonymous {
                Some(keep) => keep,
                None => {
                    let root = canonical_directory(path)?;
                    depgraph_core::Config::load(&root)?
                        .store
                        .retain_anonymous_snapshots
                }
            };
            let vacuum = if no_vacuum {
                RetentionVacuumMode::None
            } else {
                RetentionVacuumMode::ForceFull
            };
            let report = prune_single_store(
                &store_path,
                SnapshotRetentionOptions {
                    keep_recent_anonymous,
                    prune_unreferenced_attempts: !keep_failed_attempts,
                    include_runtime_sessions: include_runtime,
                    dry_run,
                    vacuum,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": "1.0",
                        "command": "store.prune",
                        "data": {
                            "store": store_path.display().to_string(),
                            "keep_anonymous": keep_recent_anonymous,
                            "report": report,
                        },
                    }))?
                );
            } else {
                print_store_prune_human(&store_path, keep_recent_anonymous, &report);
            }
            Ok(0)
        }
    }
}

fn store_gc_status_label(status: StoreGcStatus) -> &'static str {
    match status {
        StoreGcStatus::Deleted => "deleted",
        StoreGcStatus::WouldDelete => "would_delete",
        StoreGcStatus::KeptActiveRoot => "kept_active_root",
        StoreGcStatus::SkippedActiveLock => "skipped_active_lock",
        StoreGcStatus::SkippedNamedSnapshots => "skipped_named_snapshots",
        StoreGcStatus::SkippedRuntimeSessions => "skipped_runtime_sessions",
        StoreGcStatus::SkippedGracePeriod => "skipped_grace_period",
        StoreGcStatus::SkippedUnmountedExternalVolume => "skipped_unmounted_external_volume",
        StoreGcStatus::SkippedInvalidEntry => "skipped_invalid_entry",
    }
}

fn print_store_gc_human(report: &StoreGcReport) {
    println!("repositories: {}", report.repositories_dir.display());
    println!("mode: {}", if report.dry_run { "dry-run" } else { "apply" });
    for entry in &report.entries {
        let modified = entry.modified_at.as_deref().unwrap_or("unknown");
        let roots = if entry.scan_roots.is_empty() {
            "none".to_owned()
        } else {
            entry.scan_roots.join(",")
        };
        println!(
            "{} {} dir={} bytes={} modified={} named={} runtime={} roots={} reason={}",
            store_gc_status_label(entry.status),
            entry.identity,
            entry.store_dir.display(),
            entry.total_bytes,
            modified,
            entry.named_snapshot_count,
            entry.runtime_session_count,
            roots,
            entry.reason,
        );
    }
    println!(
        "summary: scanned={} deleted={} would_delete={} active={} skipped={} reclaimed_bytes={} would_reclaim_bytes={}",
        report.scanned_entries,
        report.deleted_count,
        report.would_delete_count,
        report.active_count,
        report.skipped_count,
        report.reclaimed_bytes,
        report.would_reclaim_bytes,
    );
}

fn print_store_prune_human(
    store_path: &Path,
    keep_anonymous: usize,
    report: &depgraph_store::SnapshotRetentionReport,
) {
    println!("store: {}", store_path.display());
    println!("mode: {}", if report.dry_run { "dry-run" } else { "apply" });
    println!("keep anonymous snapshots: {keep_anonymous}");
    println!("protected snapshots: {}", report.protected_snapshots);
    println!("deleted snapshots: {}", report.snapshots_deleted);
    println!(
        "deleted dependents: scans={} build_attempts={} build_audits={} runtime_sessions={} runtime_imports={} cache_entries={}",
        report.scans_deleted,
        report.build_attempts_deleted,
        report.build_audits_deleted,
        report.runtime_sessions_deleted,
        report.runtime_imports_deleted,
        report.cache_entries_deleted,
    );
    println!(
        "vacuum: {} pages={}->{} freelist={}->{} bytes={}->{}",
        report.vacuum_executed,
        report.page_count_before,
        report.page_count_after,
        report.freelist_pages_before,
        report.freelist_pages_after,
        report
            .db_bytes_before
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        report
            .db_bytes_after
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
    );
    if let Some(error) = report.vacuum_error.as_deref() {
        println!("vacuum error: {error}");
    }
}
