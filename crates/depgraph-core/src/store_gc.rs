use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use depgraph_store::{
    SnapshotRetentionOptions, SnapshotRetentionReport, Store, StoreMetadataInspection,
    inspect_store_metadata_read_only,
};
use serde::{Deserialize, Serialize};

use crate::{acquire_store_writer_lock, default_repositories_store_dir};

pub const DEFAULT_ORPHAN_GRACE_DAYS: u64 = 7;
pub const DEFAULT_EPHEMERAL_TEMP_GRACE_DAYS: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreGcOptions {
    pub dry_run: bool,
    pub grace_days: u64,
    pub temp_grace_days: u64,
    pub include_named: bool,
    pub include_runtime: bool,
    pub allow_unmounted: bool,
}

impl Default for StoreGcOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            grace_days: DEFAULT_ORPHAN_GRACE_DAYS,
            temp_grace_days: DEFAULT_EPHEMERAL_TEMP_GRACE_DAYS,
            include_named: false,
            include_runtime: false,
            allow_unmounted: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoreGcStatus {
    Deleted,
    WouldDelete,
    KeptActiveRoot,
    SkippedActiveLock,
    SkippedNamedSnapshots,
    SkippedRuntimeSessions,
    SkippedGracePeriod,
    SkippedUnmountedExternalVolume,
    SkippedInvalidEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreGcEntryReport {
    pub identity: String,
    pub store_dir: PathBuf,
    pub db_path: PathBuf,
    pub total_bytes: u64,
    pub modified_at: Option<String>,
    pub age_days: Option<u64>,
    pub scan_roots: Vec<String>,
    pub scan_count: u64,
    pub completed_snapshot_count: u64,
    pub named_snapshot_count: u64,
    pub runtime_session_count: u64,
    pub is_ephemeral_temp_root: bool,
    pub status: StoreGcStatus,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct StoreGcReport {
    pub repositories_dir: PathBuf,
    pub dry_run: bool,
    pub scanned_entries: u64,
    pub deleted_count: u64,
    pub would_delete_count: u64,
    pub skipped_count: u64,
    pub active_count: u64,
    pub reclaimed_bytes: u64,
    pub would_reclaim_bytes: u64,
    pub entries: Vec<StoreGcEntryReport>,
}

/// Inspect and optionally delete orphaned per-repository default stores under
/// the resolved `repositories/` directory (`DEPGRAPH_STORE_DIR` or OS cache dir).
pub fn collect_orphan_stores(options: &StoreGcOptions) -> Result<StoreGcReport> {
    let repositories_dir = default_repositories_store_dir()?;
    collect_orphan_stores_in(&repositories_dir, options)
}

/// Inspect and optionally delete orphaned per-repository default stores under
/// an explicit `repositories/` directory.
pub fn collect_orphan_stores_in(
    repositories_dir: &Path,
    options: &StoreGcOptions,
) -> Result<StoreGcReport> {
    collect_orphan_stores_in_at(repositories_dir, options, SystemTime::now())
}

fn collect_orphan_stores_in_at(
    repositories_dir: &Path,
    options: &StoreGcOptions,
    now: SystemTime,
) -> Result<StoreGcReport> {
    let mut report = StoreGcReport {
        repositories_dir: repositories_dir.to_path_buf(),
        dry_run: options.dry_run,
        ..Default::default()
    };

    match fs::symlink_metadata(repositories_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "refusing to scan symlinked repositories store directory {}",
                repositories_dir.display()
            );
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!(
                "repositories store path {} is not a directory",
                repositories_dir.display()
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect repositories store directory {}",
                    repositories_dir.display()
                )
            });
        }
    }

    let mut dir_entries = Vec::new();
    for entry in fs::read_dir(repositories_dir).with_context(|| {
        format!(
            "failed to read repositories store directory {}",
            repositories_dir.display()
        )
    })? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        dir_entries.push((name, entry.path()));
    }
    dir_entries.sort_by(|left, right| left.0.cmp(&right.0));

    for (identity, entry_dir) in dir_entries {
        let Ok(metadata) = fs::symlink_metadata(&entry_dir) else {
            continue;
        };
        if !metadata.is_dir() && !metadata.file_type().is_symlink() {
            // Ignore OS metadata files such as `.DS_Store`.
            continue;
        }
        let entry_report = process_repository_store_entry(&identity, &entry_dir, options, now);
        match entry_report.status {
            StoreGcStatus::Deleted => {
                report.deleted_count += 1;
                report.reclaimed_bytes = report
                    .reclaimed_bytes
                    .saturating_add(entry_report.total_bytes);
            }
            StoreGcStatus::WouldDelete => {
                report.would_delete_count += 1;
                report.would_reclaim_bytes = report
                    .would_reclaim_bytes
                    .saturating_add(entry_report.total_bytes);
            }
            StoreGcStatus::KeptActiveRoot => {
                report.active_count += 1;
            }
            StoreGcStatus::SkippedActiveLock
            | StoreGcStatus::SkippedNamedSnapshots
            | StoreGcStatus::SkippedRuntimeSessions
            | StoreGcStatus::SkippedGracePeriod
            | StoreGcStatus::SkippedUnmountedExternalVolume
            | StoreGcStatus::SkippedInvalidEntry => {
                report.skipped_count += 1;
            }
        }
        report.scanned_entries += 1;
        report.entries.push(entry_report);
    }

    Ok(report)
}

/// Prune old unnamed `completed_snapshots` and reclaim physical space inside a
/// single store while holding the store writer lock.
pub fn prune_single_store(
    store_path: &Path,
    options: SnapshotRetentionOptions,
) -> Result<SnapshotRetentionReport> {
    match fs::symlink_metadata(store_path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("refusing to prune symlinked store {}", store_path.display());
        }
        Ok(metadata) if !metadata.is_file() => {
            bail!("store path {} is not a regular file", store_path.display());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("store {} does not exist", store_path.display());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect store {}", store_path.display()));
        }
    }

    if options.dry_run {
        return Store::preview_anonymous_snapshots_read_only(store_path, options);
    }

    let writer_lock = acquire_store_writer_lock(store_path)?;
    let report = {
        let mut store = Store::open(store_path)?;
        store.prune_anonymous_snapshots(options)?
    };
    writer_lock
        .unlock()
        .context("failed to release store writer lock after prune")?;
    Ok(report)
}

fn process_repository_store_entry(
    identity: &str,
    entry_dir: &Path,
    options: &StoreGcOptions,
    now: SystemTime,
) -> StoreGcEntryReport {
    let db_path = entry_dir.join("graph.db");
    let mut entry = StoreGcEntryReport {
        identity: identity.to_owned(),
        store_dir: entry_dir.to_path_buf(),
        db_path: db_path.clone(),
        total_bytes: 0,
        modified_at: None,
        age_days: None,
        scan_roots: Vec::new(),
        scan_count: 0,
        completed_snapshot_count: 0,
        named_snapshot_count: 0,
        runtime_session_count: 0,
        is_ephemeral_temp_root: false,
        status: StoreGcStatus::SkippedInvalidEntry,
        reason: String::new(),
    };

    let Ok(dir_meta) = fs::symlink_metadata(entry_dir) else {
        entry.reason = "store directory is unreadable".to_owned();
        return entry;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        entry.reason = "store entry is a symlink or non-directory".to_owned();
        return entry;
    }

    entry.total_bytes = dir_total_bytes(entry_dir);
    let latest_mtime = latest_store_mtime(&db_path).or_else(|| dir_meta.modified().ok());
    if let Some(mtime) = latest_mtime {
        entry.modified_at =
            Some(DateTime::<Utc>::from(mtime).to_rfc3339_opts(SecondsFormat::Millis, true));
        let age = now.duration_since(mtime).unwrap_or(Duration::ZERO);
        entry.age_days = Some(age.as_secs() / 86_400);
    }

    if !is_sha256_hex(identity) {
        entry.reason = "directory name is not a repository SHA-256 identity".to_owned();
        return entry;
    }

    if is_store_lock_held(&db_path) {
        entry.status = StoreGcStatus::SkippedActiveLock;
        entry.reason = "active writer or daemon lock is held".to_owned();
        return entry;
    }

    match fs::symlink_metadata(&db_path) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        _ => {
            entry.reason = "missing or non-regular graph.db".to_owned();
            return entry;
        }
    }

    let inspection = match inspect_store_metadata_read_only(&db_path) {
        Ok(info) => info,
        Err(error) => {
            entry.reason = format!("failed to inspect SQLite metadata: {error:#}");
            return entry;
        }
    };
    populate_entry_from_inspection(&mut entry, &inspection);

    if let Some((status, reason)) = classify_candidate(&inspection, latest_mtime, now, options) {
        entry.status = status;
        entry.reason = reason;
        return entry;
    }

    if options.dry_run {
        entry.status = StoreGcStatus::WouldDelete;
        entry.reason = orphan_delete_reason(entry.is_ephemeral_temp_root);
        return entry;
    }

    // Re-acquire exclusive sidecar locks immediately before deletion and
    // re-verify all preconditions under the lock to close TOCTOU races.
    let Ok(writer_lock) = acquire_store_writer_lock(&db_path) else {
        entry.status = StoreGcStatus::SkippedActiveLock;
        entry.reason = "active writer lock acquired concurrently".to_owned();
        return entry;
    };
    let daemon_lock = match try_lock_existing_sidecar(&db_path, ".daemon-lock") {
        Ok(guard) => guard,
        Err(()) => {
            let _ = writer_lock.unlock();
            entry.status = StoreGcStatus::SkippedActiveLock;
            entry.reason = "active daemon lock acquired concurrently".to_owned();
            return entry;
        }
    };
    let runner_lock =
        match try_lock_existing_sidecar(&db_path, ".operations.sqlite.runner-purge-lock") {
            Ok(guard) => guard,
            Err(()) => {
                if let Some(guard) = daemon_lock {
                    let _ = guard.unlock();
                }
                let _ = writer_lock.unlock();
                entry.status = StoreGcStatus::SkippedActiveLock;
                entry.reason = "active operation runner lock acquired concurrently".to_owned();
                return entry;
            }
        };

    let daemon_stop_lock = match try_lock_existing_sidecar(&db_path, ".daemon-stop.lock") {
        Ok(guard) => guard,
        Err(()) => {
            drop_sidecar_guards(runner_lock, daemon_lock);
            let _ = writer_lock.unlock();
            entry.status = StoreGcStatus::SkippedActiveLock;
            entry.reason = "active daemon-stop lock acquired concurrently".to_owned();
            return entry;
        }
    };

    let rechecked = match inspect_store_metadata_read_only(&db_path) {
        Ok(info) => info,
        Err(error) => {
            drop_sidecar_guards(daemon_stop_lock, runner_lock);
            if let Some(guard) = daemon_lock {
                let _ = guard.unlock();
            }
            let _ = writer_lock.unlock();
            entry.status = StoreGcStatus::SkippedInvalidEntry;
            entry.reason = format!("failed to re-inspect SQLite metadata: {error:#}");
            return entry;
        }
    };
    populate_entry_from_inspection(&mut entry, &rechecked);
    let rechecked_mtime = latest_store_mtime(&db_path).or(latest_mtime);
    if let Some((status, reason)) = classify_candidate(&rechecked, rechecked_mtime, now, options) {
        drop_sidecar_guards(daemon_stop_lock, runner_lock);
        if let Some(guard) = daemon_lock {
            let _ = guard.unlock();
        }
        let _ = writer_lock.unlock();
        entry.status = status;
        entry.reason = reason;
        return entry;
    }

    if let Err(error) = remove_store_directory_safely(
        entry_dir,
        &db_path,
        writer_lock,
        daemon_lock,
        runner_lock,
        daemon_stop_lock,
    ) {
        entry.status = StoreGcStatus::SkippedInvalidEntry;
        entry.reason = format!("failed to remove store directory: {error:#}");
        return entry;
    }

    entry.status = StoreGcStatus::Deleted;
    entry.reason = orphan_delete_reason(entry.is_ephemeral_temp_root);
    entry
}

fn populate_entry_from_inspection(
    entry: &mut StoreGcEntryReport,
    inspection: &StoreMetadataInspection,
) {
    entry.scan_roots = inspection.scan_roots.clone();
    entry.scan_count = inspection.scan_count;
    entry.completed_snapshot_count = inspection.completed_snapshot_count;
    entry.named_snapshot_count = inspection.named_snapshot_count;
    entry.runtime_session_count = inspection.runtime_session_count;
    entry.is_ephemeral_temp_root = !inspection.scan_roots.is_empty()
        && inspection
            .scan_roots
            .iter()
            .all(|root| is_ephemeral_temp_root(Path::new(root)));
}

fn classify_candidate(
    inspection: &StoreMetadataInspection,
    latest_mtime: Option<SystemTime>,
    now: SystemTime,
    options: &StoreGcOptions,
) -> Option<(StoreGcStatus, String)> {
    if inspection.scan_roots.is_empty() {
        return Some((
            StoreGcStatus::SkippedInvalidEntry,
            "store contains no scan roots".to_owned(),
        ));
    }
    let mut first_unreadable: Option<String> = None;
    for root in &inspection.scan_roots {
        match check_root_disk_state(Path::new(root)) {
            RootDiskState::Present => {
                return Some((
                    StoreGcStatus::KeptActiveRoot,
                    "repository root exists on disk".to_owned(),
                ));
            }
            RootDiskState::Unreadable(reason) if first_unreadable.is_none() => {
                first_unreadable = Some(reason);
            }
            RootDiskState::Missing | RootDiskState::Unreadable(_) => {}
        }
    }
    if let Some(reason) = first_unreadable {
        return Some((
            StoreGcStatus::SkippedInvalidEntry,
            format!("repository root is unreadable: {reason}"),
        ));
    }
    if !options.allow_unmounted
        && inspection
            .scan_roots
            .iter()
            .any(|root| is_likely_unmounted_external_volume(Path::new(root)))
    {
        return Some((
            StoreGcStatus::SkippedUnmountedExternalVolume,
            "repository root resides on an unmounted external volume".to_owned(),
        ));
    }
    if inspection.named_snapshot_count > 0 && !options.include_named {
        return Some((
            StoreGcStatus::SkippedNamedSnapshots,
            format!(
                "protected: {} named snapshot(s)",
                inspection.named_snapshot_count
            ),
        ));
    }
    if inspection.runtime_session_count > 0 && !options.include_runtime {
        return Some((
            StoreGcStatus::SkippedRuntimeSessions,
            format!(
                "protected: {} runtime observation session(s)",
                inspection.runtime_session_count
            ),
        ));
    }

    let all_ephemeral = inspection
        .scan_roots
        .iter()
        .all(|root| is_ephemeral_temp_root(Path::new(root)));
    let required_grace_days = if all_ephemeral {
        options.temp_grace_days
    } else {
        options.grace_days
    };
    if required_grace_days > 0 {
        let required_age = Duration::from_secs(required_grace_days.saturating_mul(86_400));
        let elapsed = latest_mtime
            .and_then(|mtime| now.duration_since(mtime).ok())
            .unwrap_or(Duration::ZERO);
        if elapsed < required_age {
            let observed_days = elapsed.as_secs() / 86_400;
            return Some((
                StoreGcStatus::SkippedGracePeriod,
                format!("within {required_grace_days}-day grace period (age {observed_days}d)"),
            ));
        }
    }

    None
}

fn orphan_delete_reason(is_ephemeral_temp_root: bool) -> String {
    if is_ephemeral_temp_root {
        "missing ephemeral temp repository root".to_owned()
    } else {
        "missing repository root past grace period".to_owned()
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

enum RootDiskState {
    Present,
    Missing,
    Unreadable(String),
}

fn check_root_disk_state(path: &Path) -> RootDiskState {
    match fs::symlink_metadata(path) {
        Ok(_) => RootDiskState::Present,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            RootDiskState::Missing
        }
        Err(error) => RootDiskState::Unreadable(error.to_string()),
    }
}

pub(crate) fn is_mount_point_unmounted(mount_point: &Path) -> bool {
    let Ok(mount_meta) = fs::symlink_metadata(mount_point) else {
        return true;
    };
    if mount_meta.is_dir() {
        let Ok(mut entries) = fs::read_dir(mount_point) else {
            return true;
        };
        if entries.next().is_none() {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = mount_point.parent()
            && let Ok(parent_meta) = fs::symlink_metadata(parent)
            && mount_meta.dev() == parent_meta.dev()
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_ephemeral_temp_root(path: &Path) -> bool {
    if path.starts_with("/tmp")
        || path.starts_with("/private/tmp")
        || path.starts_with("/var/folders")
        || path.starts_with("/private/var/folders")
    {
        return true;
    }
    let env_tmp = std::env::temp_dir();
    if path.starts_with(&env_tmp) {
        return true;
    }
    if let Ok(canonical_tmp) = env_tmp.canonicalize()
        && path.starts_with(&canonical_tmp)
    {
        return true;
    }
    false
}

pub(crate) fn is_likely_unmounted_external_volume(path: &Path) -> bool {
    // Check standard external mount prefixes across Unix platforms.
    for (prefix, depth) in [
        ("/Volumes", 1usize),
        ("/mnt", 1usize),
        ("/media", 2usize),
        ("/run/media", 2usize),
    ] {
        if let Ok(rest) = path.strip_prefix(prefix) {
            let mut mount_point = PathBuf::from(prefix);
            let mut count = 0usize;
            for component in rest.components() {
                if let Component::Normal(part) = component {
                    mount_point.push(part);
                    count += 1;
                    if count == depth {
                        return is_mount_point_unmounted(&mount_point);
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(Component::Prefix(prefix)) = path.components().next() {
            let root = PathBuf::from(prefix.as_os_str()).join("\\");
            if !matches!(check_root_disk_state(&root), RootDiskState::Present) {
                return true;
            }
        }
    }
    false
}

fn drop_sidecar_guards(
    runner_lock: Option<SidecarLockGuard>,
    daemon_lock: Option<SidecarLockGuard>,
) {
    if let Some(guard) = runner_lock {
        let _ = guard.unlock();
    }
    if let Some(guard) = daemon_lock {
        let _ = guard.unlock();
    }
}

const OWNED_STORE_PAYLOAD_SUFFIXES: [&str; 10] = [
    "",
    "-wal",
    "-shm",
    "-journal",
    ".daemon-status.json",
    ".daemon-stop",
    ".operations.sqlite",
    ".operations.sqlite-wal",
    ".operations.sqlite-shm",
    ".operations.sqlite-journal",
];

const OWNED_STORE_LOCK_SUFFIXES: [&str; 4] = [
    ".daemon-stop.lock",
    ".operations.sqlite.runner-purge-lock",
    ".daemon-lock",
    ".writer-lock",
];

const OWNED_STORE_TEMP_PREFIXES: [&str; 2] = [
    "graph.db.daemon-status.json.tmp-",
    "graph.db.daemon-stop.tmp-",
];

fn is_owned_store_temp_file_name(name: &str) -> bool {
    OWNED_STORE_TEMP_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn is_owned_store_file_name(name: &str) -> bool {
    OWNED_STORE_PAYLOAD_SUFFIXES
        .iter()
        .chain(OWNED_STORE_LOCK_SUFFIXES.iter())
        .any(|suffix| name == format!("graph.db{suffix}"))
        || is_owned_store_temp_file_name(name)
}

fn collect_owned_temp_sidecar_paths(entry_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut temp_paths = Vec::new();
    for entry in fs::read_dir(entry_dir)
        .with_context(|| format!("failed to list store directory {}", entry_dir.display()))?
    {
        let entry = entry.with_context(|| {
            format!("failed to read directory entry in {}", entry_dir.display())
        })?;
        let path = entry.path();
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            bail!(
                "refusing to delete store directory containing non-UTF-8 entry {}",
                path.display()
            );
        };
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to remove store directory containing symlink {}",
                path.display()
            );
        }
        if name == ".depgraph" {
            if !meta.is_dir() {
                bail!("unexpected non-directory at {}", path.display());
            }
            continue;
        }
        if !meta.is_file() || !is_owned_store_file_name(name) {
            bail!("unexpected entry in store directory: {}", path.display());
        }
        if is_owned_store_temp_file_name(name) {
            temp_paths.push(path);
        }
    }
    Ok(temp_paths)
}

fn remove_owned_temp_sidecars(temp_paths: &[PathBuf]) -> Result<()> {
    for path in temp_paths {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("failed to remove {}", path.display()));
            }
        }
    }
    Ok(())
}

fn remove_owned_checkpoint_dir_while_locked(entry_dir: &Path) -> Result<()> {
    let checkpoint_dir = entry_dir.join(".depgraph");
    match fs::symlink_metadata(&checkpoint_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "refusing to remove symlinked checkpoint directory {}",
                checkpoint_dir.display()
            );
        }
        Ok(meta) if meta.is_dir() => {
            fs::remove_dir_all(&checkpoint_dir).with_context(|| {
                format!(
                    "failed to remove checkpoint directory {}",
                    checkpoint_dir.display()
                )
            })?;
        }
        Ok(_) => {
            bail!("unexpected non-directory at {}", checkpoint_dir.display());
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect checkpoint directory {}",
                    checkpoint_dir.display()
                )
            });
        }
    }
    Ok(())
}

fn remove_store_directory_safely(
    entry_dir: &Path,
    db_path: &Path,
    writer_lock: crate::StoreLockGuard,
    daemon_lock: Option<SidecarLockGuard>,
    runner_lock: Option<SidecarLockGuard>,
    daemon_stop_lock: Option<SidecarLockGuard>,
) -> Result<()> {
    // Preflight before removing `graph.db` so an unrecognized file or symlink
    // never leaves a partially deleted store directory behind.
    let preflight = collect_owned_temp_sidecar_paths(entry_dir);
    let temp_paths = match preflight {
        Ok(paths) => paths,
        Err(error) => {
            drop_sidecar_guards(daemon_stop_lock, runner_lock);
            if let Some(guard) = daemon_lock {
                let _ = guard.unlock();
            }
            let _ = writer_lock.unlock();
            return Err(error);
        }
    };

    #[cfg(unix)]
    {
        let remove_res = remove_owned_checkpoint_dir_while_locked(entry_dir)
            .and_then(|()| remove_owned_temp_sidecars(&temp_paths))
            .and_then(|()| {
                remove_store_payload_files_while_locked(db_path, &OWNED_STORE_PAYLOAD_SUFFIXES)
            })
            .and_then(|()| {
                remove_store_payload_files_while_locked(db_path, &OWNED_STORE_LOCK_SUFFIXES)
            })
            .and_then(|()| {
                fs::remove_dir(entry_dir).with_context(|| {
                    format!(
                        "store directory {} is not empty after removing owned files",
                        entry_dir.display()
                    )
                })
            });
        drop_sidecar_guards(daemon_stop_lock, runner_lock);
        if let Some(guard) = daemon_lock {
            let _ = guard.unlock();
        }
        let _ = writer_lock.unlock();
        drop(writer_lock);
        remove_res
    }
    #[cfg(not(unix))]
    {
        let payload_res = remove_owned_checkpoint_dir_while_locked(entry_dir)
            .and_then(|()| remove_owned_temp_sidecars(&temp_paths))
            .and_then(|()| {
                remove_store_payload_files_while_locked(db_path, &OWNED_STORE_PAYLOAD_SUFFIXES)
            });
        drop_sidecar_guards(daemon_stop_lock, runner_lock);
        if let Some(guard) = daemon_lock {
            let _ = guard.unlock();
        }
        let _ = writer_lock.unlock();
        drop(writer_lock);
        payload_res?;
        let _ = remove_store_payload_files_while_locked(db_path, &OWNED_STORE_LOCK_SUFFIXES);
        fs::remove_dir(entry_dir).with_context(|| {
            format!(
                "store directory {} is not empty after removing owned files",
                entry_dir.display()
            )
        })
    }
}

fn with_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = OsString::from(path.as_os_str());
    value.push(suffix);
    PathBuf::from(value)
}

fn is_store_lock_held(db_path: &Path) -> bool {
    for suffix in [
        ".writer-lock",
        ".daemon-lock",
        ".daemon-stop.lock",
        ".operations.sqlite.runner-purge-lock",
    ] {
        let lock_path = with_path_suffix(db_path, suffix);
        let meta = match fs::symlink_metadata(&lock_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        if !meta.file_type().is_file() {
            return true;
        }
        let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
            return true;
        };
        if file.try_lock().is_err() {
            return true;
        }
        let _ = file.unlock();
    }
    false
}

struct SidecarLockGuard(File);

impl SidecarLockGuard {
    fn unlock(&self) -> std::io::Result<()> {
        self.0.unlock()
    }
}

impl Drop for SidecarLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn try_lock_existing_sidecar(
    db_path: &Path,
    suffix: &str,
) -> std::result::Result<Option<SidecarLockGuard>, ()> {
    let lock_path = with_path_suffix(db_path, suffix);
    let meta = match fs::symlink_metadata(&lock_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if !meta.file_type().is_file() {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|_| ())?;
    file.try_lock().map_err(|_| ())?;
    Ok(Some(SidecarLockGuard(file)))
}

fn remove_store_payload_files_while_locked(db_path: &Path, suffixes: &[&str]) -> Result<()> {
    for suffix in suffixes {
        let target = with_path_suffix(db_path, suffix);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing to remove symlinked file {}", target.display());
            }
            Ok(meta) if meta.is_file() => {
                fs::remove_file(&target)
                    .with_context(|| format!("failed to remove {}", target.display()))?;
            }
            Ok(_) => {
                bail!("unexpected non-file at {}", target.display());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect {}", target.display()));
            }
        }
    }
    Ok(())
}

fn latest_store_mtime(db_path: &Path) -> Option<SystemTime> {
    let mut latest = None::<SystemTime>;
    for suffix in ["", "-wal"] {
        let target = with_path_suffix(db_path, suffix);
        if let Ok(meta) = fs::symlink_metadata(&target) {
            // Opening a WAL-mode database with SQLITE_OPEN_READ_ONLY can leave a
            // zero-byte `-wal` sidecar with the inspection timestamp; ignore empty
            // WAL files so `--dry-run` and read-only checks do not reset grace age.
            if suffix == "-wal" && meta.len() == 0 {
                continue;
            }
            if let Ok(mtime) = meta.modified() {
                latest = Some(match latest {
                    Some(current) => current.max(mtime),
                    None => mtime,
                });
            }
        }
    }
    latest
}

fn dir_total_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() && entry.file_name() == ".depgraph" {
            total = total.saturating_add(recursive_dir_bytes_no_symlinks(&path));
        }
    }
    total
}

fn recursive_dir_bytes_no_symlinks(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(recursive_dir_bytes_no_symlinks(&path));
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository_identity;
    use depgraph_store::{
        CoverageRecord, ProfileRecord, RuntimeSessionDelta, RuntimeSessionRecord,
    };
    use serde_json::json;

    fn seed_store_with_root(
        repositories_dir: &Path,
        root: &Path,
        named: bool,
        with_runtime: bool,
    ) -> Result<(String, PathBuf)> {
        let identity = repository_identity(root);
        let store_dir = repositories_dir.join(&identity);
        let db_path = store_dir.join("graph.db");
        let mut store = Store::open(&db_path)?;
        store.start_scan("scan-1", root, false)?;
        let coverage = json!({
            "profiles": 1,
            "files_discovered": 1,
            "files_analyzed": 1,
            "files_skipped": 0,
            "dependency_sites": 0,
            "resolved": 0,
            "candidates": 0,
            "external": 0,
            "unresolved": 0,
            "unsupported_syntax": 0,
            "project_code_executed": false,
            "completeness": ["syntax-complete"],
            "reasons": []
        });
        let events = [
            json!({
                "event": "scan_started",
                "protocol_version": "1.0",
                "scan_id": "scan-1",
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": 1,
                "root": root.to_string_lossy(),
                "safe_mode": true,
                "project_code_executed": false
            }),
            json!({
                "event": "profile_declared",
                "protocol_version": "1.0",
                "scan_id": "scan-1",
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": 2,
                "profile": {
                    "id": "web:production:server",
                    "language": "typescript",
                    "toolchain": "typescript 5.8",
                    "command": "scan",
                    "target": "server",
                    "features": [],
                    "environment": {"mode": "production"},
                    "source_revision": "rev-1",
                    "properties": {}
                }
            }),
            json!({
                "event": "node_upsert",
                "protocol_version": "1.0",
                "scan_id": "scan-1",
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": 3,
                "node": {
                    "id": "file:index",
                    "kind": "file",
                    "locator": "file://src/index.ts",
                    "display_name": "src/index.ts",
                    "properties": {"path": "src/index.ts"}
                }
            }),
            json!({
                "event": "file_completed",
                "protocol_version": "1.0",
                "scan_id": "scan-1",
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": 4,
                "path": "src/index.ts",
                "discovered_sites": 0,
                "emitted_sites": 0,
                "skipped_sites": 0,
                "skipped": false
            }),
            json!({
                "event": "profile_completed",
                "protocol_version": "1.0",
                "scan_id": "scan-1",
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": 5,
                "profile_id": "web:production:server",
                "coverage": coverage.clone(),
            }),
            json!({
                "event": "scan_completed",
                "protocol_version": "1.0",
                "scan_id": "scan-1",
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": 6,
                "coverage": coverage
            }),
        ];
        let refs = events.iter().collect::<Vec<_>>();
        store.ingest_events(&refs)?;
        store.finish_scan("scan-1", "completed", None, true)?;
        let snapshot_id = store
            .current_snapshot_id()?
            .context("completed snapshot missing")?;
        if named {
            store.create_snapshot_name("keep-me", &snapshot_id)?;
        }
        if with_runtime {
            let base = store.load_completed_snapshot(&snapshot_id)?;
            let effective_input_id =
                depgraph_store::canonical_effective_input_id(&base.profiles[0]);
            let profile_id = "web:runtime:test".to_owned();
            let delta = RuntimeSessionDelta {
                session: RuntimeSessionRecord {
                    id: "rt-1".to_owned(),
                    base_snapshot_id: snapshot_id,
                    source_session_id: "src-rt-1".to_owned(),
                    schema_version: "1.0".to_owned(),
                    status: "completed".to_owned(),
                    trace_digest: format!("runtime-trace:sha256:{}", "1".repeat(64)),
                    profile_id: profile_id.clone(),
                    parent_profile_id: Some("web:production:server".to_owned()),
                    profile_status: "resolved".to_owned(),
                    profile_reason: None,
                    profile: ProfileRecord {
                        id: profile_id,
                        language: "typescript".to_owned(),
                        toolchain: None,
                        command: None,
                        target: Some("server".to_owned()),
                        features: Vec::new(),
                        environment: json!({"name": "prod"}),
                        source_revision: Some("rev-1".to_owned()),
                        properties: json!({
                            "profile_phase": "runtime",
                            "parent_profile_id": "web:production:server",
                            "effective_input_id": effective_input_id,
                            "profile_status": "resolved",
                            "profile_reason": null,
                        }),
                        coverage: None,
                    },
                    environment: json!({"name": "prod"}),
                    redaction: json!({"redacted_value_count": 0}),
                    started_at: "2026-01-01T00:00:00.000Z".to_owned(),
                    ended_at: Some("2026-01-01T00:00:01.000Z".to_owned()),
                    first_observed_at: "2026-01-01T00:00:00.000Z".to_owned(),
                    last_observed_at: "2026-01-01T00:00:01.000Z".to_owned(),
                    event_count: 1,
                    observation_count: 1,
                    resolved_targets: 0,
                    external_targets: 0,
                    unresolved_targets: 0,
                    redacted_values: 0,
                    coverage: CoverageRecord {
                        profiles: 1,
                        project_code_executed: true,
                        completeness: vec!["runtime-observed".to_owned()],
                        ..CoverageRecord::default()
                    },
                    created_at: "2026-01-01T00:00:01.000Z".to_owned(),
                },
                nodes: Vec::new(),
                sites: Vec::new(),
                edges: Vec::new(),
                evidence: Vec::new(),
                diagnostics: Vec::new(),
            };
            let current = store.current_snapshot_id()?.unwrap();
            store.import_runtime_session(&current, delta)?;
        }
        Ok((identity, db_path))
    }

    #[test]
    fn orphan_gc_respects_locks_named_runtime_grace_and_ephemeral_temp_rules() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repos_dir = temp.path().join("repositories");
        fs::create_dir_all(&repos_dir)?;

        // 1. Active existing workspace -> KeptActiveRoot.
        let active_root = temp.path().join("active-workspace");
        fs::create_dir(&active_root)?;
        let (active_id, active_db) = seed_store_with_root(&repos_dir, &active_root, false, false)?;

        // 2. Deleted ephemeral temp checkout -> deleted immediately with default grace (temp_grace_days=0).
        let ephemeral_root = Path::new("/private/tmp/depgraph-gc-nonexistent-ephemeral");
        let (ephemeral_id, ephemeral_db) =
            seed_store_with_root(&repos_dir, ephemeral_root, false, false)?;

        // 3. Deleted non-temp root within 7-day grace period -> SkippedGracePeriod by default.
        let regular_orphan = Path::new("/nonexistent-regular-root/worktree-a");
        let (grace_id, grace_db) = seed_store_with_root(&repos_dir, regular_orphan, false, false)?;

        // 4. Deleted ephemeral root with active writer lock -> SkippedActiveLock.
        let locked_root = Path::new("/private/tmp/depgraph-gc-nonexistent-locked");
        let (locked_id, locked_db) = seed_store_with_root(&repos_dir, locked_root, false, false)?;
        let _held_lock = acquire_store_writer_lock(&locked_db)?;

        // 5. Deleted ephemeral root with named snapshot -> SkippedNamedSnapshots unless include_named.
        let named_root = Path::new("/private/tmp/depgraph-gc-nonexistent-named");
        let (named_id, named_db) = seed_store_with_root(&repos_dir, named_root, true, false)?;

        // 6. Deleted ephemeral root with runtime session -> SkippedRuntimeSessions unless include_runtime.
        let runtime_root = Path::new("/private/tmp/depgraph-gc-nonexistent-runtime");
        let (runtime_id, runtime_db) = seed_store_with_root(&repos_dir, runtime_root, false, true)?;

        // 7. Unmounted external volume path -> SkippedUnmountedExternalVolume.
        let external_root = Path::new("/Volumes/DepgraphNonExistentSSD/repo");
        let (external_id, external_db) =
            seed_store_with_root(&repos_dir, external_root, false, false)?;

        // Dry run first.
        let dry = collect_orphan_stores_in(
            &repos_dir,
            &StoreGcOptions {
                dry_run: true,
                ..Default::default()
            },
        )?;
        assert_eq!(dry.scanned_entries, 7);
        assert_eq!(dry.would_delete_count, 1);
        assert_eq!(dry.active_count, 1);
        assert_eq!(dry.skipped_count, 5);
        assert!(ephemeral_db.exists());

        let status_of = |report: &StoreGcReport, id: &str| {
            report
                .entries
                .iter()
                .find(|e| e.identity == id)
                .map(|e| e.status)
                .unwrap_or_else(|| panic!("missing entry {id}"))
        };
        assert_eq!(status_of(&dry, &active_id), StoreGcStatus::KeptActiveRoot);
        assert_eq!(status_of(&dry, &ephemeral_id), StoreGcStatus::WouldDelete);
        assert_eq!(
            status_of(&dry, &grace_id),
            StoreGcStatus::SkippedGracePeriod
        );
        assert_eq!(
            status_of(&dry, &locked_id),
            StoreGcStatus::SkippedActiveLock
        );
        assert_eq!(
            status_of(&dry, &named_id),
            StoreGcStatus::SkippedNamedSnapshots
        );
        assert_eq!(
            status_of(&dry, &runtime_id),
            StoreGcStatus::SkippedRuntimeSessions
        );
        assert_eq!(
            status_of(&dry, &external_id),
            StoreGcStatus::SkippedUnmountedExternalVolume
        );

        // Actual GC with default options: deletes only the unlocked, unnamed, non-runtime ephemeral store.
        let real = collect_orphan_stores_in(&repos_dir, &StoreGcOptions::default())?;
        assert_eq!(real.deleted_count, 1);
        assert!(!ephemeral_db.exists());
        assert!(active_db.exists());
        assert!(grace_db.exists());
        assert!(locked_db.exists());
        assert!(named_db.exists());
        assert!(runtime_db.exists());
        assert!(external_db.exists());

        // Simulate 10 days passing -> regular orphan past grace period is deleted; unmounted volume still skipped.
        let future = SystemTime::now() + Duration::from_secs(10 * 86_400);
        let aged = collect_orphan_stores_in_at(&repos_dir, &StoreGcOptions::default(), future)?;
        assert_eq!(aged.deleted_count, 1);
        assert_eq!(status_of(&aged, &grace_id), StoreGcStatus::Deleted);
        assert_eq!(
            status_of(&aged, &external_id),
            StoreGcStatus::SkippedUnmountedExternalVolume
        );
        assert!(!grace_db.exists());
        assert!(external_db.exists());

        // Explicit flags delete named + runtime stores, while still skipping active lock & active root.
        let forced = collect_orphan_stores_in(
            &repos_dir,
            &StoreGcOptions {
                dry_run: false,
                grace_days: 7,
                temp_grace_days: 0,
                include_named: true,
                include_runtime: true,
                allow_unmounted: false,
            },
        )?;
        assert_eq!(forced.deleted_count, 2);
        assert!(!named_db.exists());
        assert!(!runtime_db.exists());
        assert!(locked_db.exists());
        assert!(active_db.exists());
        Ok(())
    }

    #[test]
    fn orphan_gc_real_time_aged_db_deletes_after_dry_run_and_protects_unreadable_and_stub_mounts()
    -> Result<()> {
        let sandbox = tempfile::tempdir()?;
        let repos_dir = sandbox.path().join("repositories");
        fs::create_dir_all(&repos_dir)?;

        // 1. Real-time aged orphan store (non-ephemeral missing root, graph.db mtime 10 days ago).
        let aged_root = Path::new("/nonexistent-regular-root/deleted-long-ago");
        let (aged_id, aged_db) = seed_store_with_root(&repos_dir, aged_root, false, false)?;
        let ten_days_ago = SystemTime::now() - Duration::from_secs(10 * 86_400);
        OpenOptions::new()
            .write(true)
            .open(&aged_db)?
            .set_modified(ten_days_ago)?;

        // Dry-run opens SQLite read-only (which on WAL mode can touch/create sidecars)
        // and must still report WouldDelete and NOT reset the grace age for the real run.
        let dry = collect_orphan_stores_in(
            &repos_dir,
            &StoreGcOptions {
                dry_run: true,
                ..Default::default()
            },
        )?;
        assert_eq!(dry.would_delete_count, 1);
        assert_eq!(dry.entries[0].identity, aged_id);
        assert_eq!(dry.entries[0].status, StoreGcStatus::WouldDelete);

        let real = collect_orphan_stores_in(&repos_dir, &StoreGcOptions::default())?;
        assert_eq!(real.deleted_count, 1);
        assert!(!aged_db.exists());
        assert!(!aged_db.parent().expect("aged parent").exists());

        // 2. Empty directory or same-filesystem directory at mountpoint must be treated as unmounted.
        let empty_mount = sandbox.path().join("empty-mount");
        fs::create_dir_all(&empty_mount)?;
        assert!(is_mount_point_unmounted(&empty_mount));
        let same_dev_nonempty = sandbox.path().join("nonempty-stub");
        fs::create_dir_all(same_dev_nonempty.join("marker"))?;
        #[cfg(unix)]
        assert!(is_mount_point_unmounted(&same_dev_nonempty));

        // 3. Store that previously ran daemon (`.daemon-stop.lock`, `.daemon-status.json.tmp-*`,
        //    and `.depgraph/` checkpoints) deletes cleanly and counts `.depgraph/` bytes.
        let daemon_used_root = Path::new("/private/tmp/depgraph-gc-daemon-used");
        let (daemon_id, daemon_db) =
            seed_store_with_root(&repos_dir, daemon_used_root, false, false)?;
        let daemon_store_dir = daemon_db.parent().expect("daemon store dir");
        fs::write(daemon_store_dir.join("graph.db.daemon-stop.lock"), b"")?;
        fs::write(
            daemon_store_dir.join("graph.db.daemon-status.json.tmp-123-abc"),
            b"{}",
        )?;
        let checkpoint_dir = daemon_store_dir
            .join(".depgraph")
            .join("analysis-checkpoints-v1");
        fs::create_dir_all(&checkpoint_dir)?;
        let checkpoint_bytes = vec![b'z'; 4096];
        fs::write(checkpoint_dir.join("unit.json"), &checkpoint_bytes)?;

        // 4. Store containing an unrecognized foreign file must skip deletion without removing `graph.db`.
        let unexpected_root = Path::new("/private/tmp/depgraph-gc-unexpected-file");
        let (unexpected_id, unexpected_db) =
            seed_store_with_root(&repos_dir, unexpected_root, false, false)?;
        fs::write(
            unexpected_db
                .parent()
                .expect("unexpected dir")
                .join("keep-me.txt"),
            b"do not orphan",
        )?;

        let daemon_gc = collect_orphan_stores_in(&repos_dir, &StoreGcOptions::default())?;
        let daemon_entry = daemon_gc
            .entries
            .iter()
            .find(|entry| entry.identity == daemon_id)
            .expect("daemon store entry");
        assert_eq!(daemon_entry.status, StoreGcStatus::Deleted);
        assert!(daemon_entry.total_bytes >= checkpoint_bytes.len() as u64);
        assert!(!daemon_store_dir.exists());

        let unexpected_entry = daemon_gc
            .entries
            .iter()
            .find(|entry| entry.identity == unexpected_id)
            .expect("unexpected file entry");
        assert_eq!(unexpected_entry.status, StoreGcStatus::SkippedInvalidEntry);
        assert!(unexpected_db.exists());

        // 5. Unreadable root (e.g. chmod 000 parent directory on Unix) must never be deleted.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked_parent = sandbox.path().join("unreadable-parent");
            let unreadable_root = locked_parent.join("repo");
            fs::create_dir_all(&unreadable_root)?;
            let (unreadable_id, unreadable_db) =
                seed_store_with_root(&repos_dir, &unreadable_root, false, false)?;
            fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000))?;
            let gc_result = collect_orphan_stores_in(
                &repos_dir,
                &StoreGcOptions {
                    grace_days: 0,
                    temp_grace_days: 0,
                    ..Default::default()
                },
            );
            let _ = fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755));
            let gc = gc_result?;
            let entry = gc
                .entries
                .iter()
                .find(|entry| entry.identity == unreadable_id)
                .expect("unreadable entry");
            // Running as root bypasses chmod 000 and sees KeptActiveRoot; normal users see SkippedInvalidEntry.
            assert!(
                matches!(
                    entry.status,
                    StoreGcStatus::SkippedInvalidEntry | StoreGcStatus::KeptActiveRoot
                ),
                "unexpected status for unreadable root: {:?} ({})",
                entry.status,
                entry.reason
            );
            assert!(unreadable_db.exists());
        }
        Ok(())
    }
}
