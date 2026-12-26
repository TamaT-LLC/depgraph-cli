//! Scan-scoped memo of worker artifact digests and toolchain identities.
//!
//! Every analysis work item derives its checkpoint execution digest from the
//! worker artifact and toolchain identities. Hashing a multi-megabyte runtime
//! and probing its version once per unit dominated checkpoint validation, so
//! one scan memoizes them behind a file stamp: an entry is reused only while
//! the canonical artifact keeps the device, inode, size, modification time,
//! and status change time it had when it was fully read. A stamp is trusted
//! only once the file has been quiet for [`RACY_STAMP_WINDOW`], so a change
//! within one timestamp tick of the observation still forces a full read.
//!
//! The memo belongs to one scan; a later scan in the same process starts
//! from an empty memo and recomputes every identity.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use sha2::{Digest, Sha256};

/// How long a file's last change must lie in the past before its stamp
/// stands in for its content (covers 2 s FAT timestamps).
pub(crate) const RACY_STAMP_WINDOW: Duration = Duration::from_secs(2);

/// Whether a toolchain identity may come from the memo or must re-run the
/// version probe.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum ToolOutputCheck {
    /// Reuse a probe output recorded for an unchanged tool artifact.
    Memoized,
    /// Re-run the version probe. A tool can select another toolchain without
    /// changing its own artifact (for example `GOTOOLCHAIN=auto`), so a
    /// checkpoint write compares the fresh probe output as before.
    Rerun,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

/// Scan-scoped cache of verified runtime `--version` outputs (such as `node --version`),
/// keyed by canonical executable path and validated against its [`FileStamp`].
#[derive(Debug)]
pub(crate) struct RuntimeVersionCache {
    enabled: bool,
    racy_window: Duration,
    entries: Mutex<HashMap<PathBuf, (FileStamp, String)>>,
}

impl RuntimeVersionCache {
    fn new(enabled: bool, racy_window: Duration) -> Self {
        Self {
            enabled,
            racy_window,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn trusted_stamp(&self, path: &Path) -> Option<FileStamp> {
        if !self.enabled {
            return None;
        }
        let canonical = path.canonicalize().ok()?;
        file_stamp(&canonical, self.racy_window)
    }

    pub(crate) fn get(&self, program: &Path) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let canonical = program.canonicalize().ok()?;
        let stamp = file_stamp(&canonical, self.racy_window)?;
        let entries = self.entries.lock().ok()?;
        entries
            .get(&canonical)
            .filter(|(cached, _)| *cached == stamp)
            .map(|(_, version)| version.clone())
    }

    pub(crate) fn remember_if_unchanged(
        &self,
        program: &Path,
        before: Option<FileStamp>,
        version: &str,
    ) {
        if !self.enabled {
            return;
        }
        let Some(before) = before else {
            return;
        };
        let Ok(canonical) = program.canonicalize() else {
            return;
        };
        if file_stamp(&canonical, self.racy_window) == Some(before)
            && let Ok(mut entries) = self.entries.lock()
        {
            entries.insert(canonical, (before, version.to_owned()));
        }
    }
}

/// A full read of one canonical artifact. `stamp` is `None` when the stamp
/// cannot stand in for the content; callers then re-read the file.
#[derive(Debug, Clone, Copy)]
pub(super) struct ArtifactObservation {
    pub(super) digest: [u8; 32],
    pub(super) stamp: Option<FileStamp>,
}

#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub(super) struct ToolKey {
    pub(super) artifact: PathBuf,
    pub(super) program: PathBuf,
    pub(super) name: String,
    pub(super) arguments: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct ToolProbe {
    pub(super) stamp: FileStamp,
    pub(super) identity: String,
    pub(super) stdout: Vec<u8>,
}

/// Worker artifact and toolchain identities observed during one scan.
#[derive(Debug)]
pub(crate) struct ToolFingerprintMemo {
    enabled: bool,
    racy_window: Duration,
    artifacts: Mutex<HashMap<PathBuf, (FileStamp, [u8; 32])>>,
    tools: Mutex<HashMap<ToolKey, ToolProbe>>,
    runtime_versions: Arc<RuntimeVersionCache>,
    full_reads: AtomicU64,
    tool_runs: AtomicU64,
}

impl Default for ToolFingerprintMemo {
    fn default() -> Self {
        Self::with_racy_window(true, RACY_STAMP_WINDOW)
    }
}

impl ToolFingerprintMemo {
    /// A memo that never records an observation: every call reads every
    /// artifact and runs every probe, exactly as without a memo.
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self::with_racy_window(false, RACY_STAMP_WINDOW)
    }

    fn with_racy_window(enabled: bool, racy_window: Duration) -> Self {
        Self {
            enabled,
            racy_window,
            artifacts: Mutex::new(HashMap::new()),
            tools: Mutex::new(HashMap::new()),
            runtime_versions: Arc::new(RuntimeVersionCache::new(enabled, racy_window)),
            full_reads: AtomicU64::new(0),
            tool_runs: AtomicU64::new(0),
        }
    }

    pub(crate) fn runtime_version_cache(&self) -> Arc<RuntimeVersionCache> {
        Arc::clone(&self.runtime_versions)
    }

    #[cfg(test)]
    pub(crate) fn without_racy_window() -> Self {
        Self::with_racy_window(true, Duration::ZERO)
    }

    #[cfg(test)]
    pub(crate) fn full_reads(&self) -> u64 {
        self.full_reads.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn tool_runs(&self) -> u64 {
        self.tool_runs.load(Ordering::Relaxed)
    }

    /// The stamp of `path` when it may stand in for the file content.
    pub(super) fn trusted_stamp(&self, path: &Path) -> Option<FileStamp> {
        if !self.enabled {
            return None;
        }
        file_stamp(path, self.racy_window)
    }

    /// The SHA-256 digest of a canonical artifact, from the memo while its
    /// stamp is unchanged and from a full read otherwise.
    pub(super) fn artifact_digest(&self, artifact: &Path) -> Result<ArtifactObservation, ()> {
        let before = self.trusted_stamp(artifact);
        if let Some(stamp) = before
            && let Some(digest) = self.artifacts.lock().ok().and_then(|artifacts| {
                artifacts
                    .get(artifact)
                    .filter(|(cached, _)| *cached == stamp)
                    .map(|(_, digest)| *digest)
            })
        {
            return Ok(ArtifactObservation {
                digest,
                stamp: Some(stamp),
            });
        }
        let digest = hash_file_streaming(artifact).map_err(|_| ())?;
        self.full_reads.fetch_add(1, Ordering::Relaxed);
        // A stamp observed on both sides of the read binds it to the content.
        let stamp = before.filter(|stamp| self.trusted_stamp(artifact) == Some(*stamp));
        if let Some(stamp) = stamp
            && let Ok(mut artifacts) = self.artifacts.lock()
        {
            artifacts.insert(artifact.to_owned(), (stamp, digest));
        }
        Ok(ArtifactObservation { digest, stamp })
    }

    /// Whether `artifact` still holds the content `observation` read.
    pub(super) fn artifact_unchanged(
        &self,
        artifact: &Path,
        observation: &ArtifactObservation,
    ) -> bool {
        match observation.stamp {
            Some(stamp) => self.trusted_stamp(artifact) == Some(stamp),
            None => {
                self.full_reads.fetch_add(1, Ordering::Relaxed);
                hash_file_streaming(artifact).is_ok_and(|digest| digest == observation.digest)
            }
        }
    }

    pub(super) fn tool_probe(&self, key: &ToolKey) -> Option<(String, Vec<u8>)> {
        let stamp = self.trusted_stamp(&key.artifact)?;
        let tools = self.tools.lock().ok()?;
        tools
            .get(key)
            .filter(|probe| probe.stamp == stamp)
            .map(|probe| (probe.identity.clone(), probe.stdout.clone()))
    }

    pub(super) fn record_tool_run(&self) {
        self.tool_runs.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn remember_tool_probe(&self, key: ToolKey, probe: ToolProbe) {
        if let Ok(mut tools) = self.tools.lock() {
            tools.insert(key, probe);
        }
    }
}

pub(crate) fn hash_file_streaming(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().into())
}

#[cfg(unix)]
pub(crate) fn file_stamp_from_metadata(
    metadata: &fs::Metadata,
    racy_window: Duration,
) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;

    if !metadata.is_file() {
        return None;
    }
    let stamp = FileStamp {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
        modified: (metadata.mtime(), metadata.mtime_nsec()),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let latest = stamp.modified.max(stamp.changed);
    let latest = Duration::from_secs(u64::try_from(latest.0).ok()?)
        + Duration::from_nanos(u64::try_from(latest.1).ok()?);
    // A change in the same timestamp tick as this observation, or a clock
    // that runs behind the file system, would leave the stamp unchanged.
    (latest + racy_window < now).then_some(stamp)
}

#[cfg(not(unix))]
pub(crate) fn file_stamp_from_metadata(
    _metadata: &fs::Metadata,
    _racy_window: Duration,
) -> Option<FileStamp> {
    None
}

#[cfg(unix)]
fn file_stamp(path: &Path, racy_window: Duration) -> Option<FileStamp> {
    let metadata = fs::metadata(path).ok()?;
    file_stamp_from_metadata(&metadata, racy_window)
}

#[cfg(not(unix))]
fn file_stamp(_path: &Path, _racy_window: Duration) -> Option<FileStamp> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn remember_tool_probe_does_not_overwrite_neutral_runtime_version_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let shim = dir.path().join("node");
        fs::write(&shim, "#!/bin/sh\necho v24.0.0\n").expect("write shim");
        let canonical = shim.canonicalize().expect("canonicalize shim");

        let memo = ToolFingerprintMemo::without_racy_window();
        let runtime_cache = memo.runtime_version_cache();
        let before = runtime_cache.trusted_stamp(&shim);
        assert!(before.is_some(), "trusted_stamp must succeed on unix");
        runtime_cache.remember_if_unchanged(&shim, before, "v24.0.0\n");
        assert_eq!(runtime_cache.get(&shim).as_deref(), Some("v24.0.0\n"));

        // A cwd-dependent fingerprint probe (e.g. a mise/Volta shim picking Node 20
        // in the repo directory) must NOT overwrite the neutral-directory probe cached
        // for web worker validation.
        let stamp = before.expect("checked above");
        memo.remember_tool_probe(
            ToolKey {
                artifact: canonical,
                program: shim.clone(),
                name: "node".to_owned(),
                arguments: vec!["--version".to_owned()],
            },
            ToolProbe {
                stamp,
                identity: "node-v20".to_owned(),
                stdout: b"v20.11.0\n".to_vec(),
            },
        );

        assert_eq!(runtime_cache.get(&shim).as_deref(), Some("v24.0.0\n"));
    }
}
