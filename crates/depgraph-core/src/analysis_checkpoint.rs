//! Disposable, atomic checkpoints for independently validated analysis units.
//!
//! These files are acceleration data, never a published Store snapshot or an
//! operation lease. Events that the Store takes from them must pass the worker
//! protocol validator again, unless the scan before noted the digest of events
//! that passed it.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use depgraph_protocol::plain_length;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    repeated_scan::CompletedScanRecord,
    worker::{EncodedEvent, WorkerEvents},
};

const CONTRACT: &str = "depgraph-analysis-checkpoint-v1";
const MAX_ENTRIES: usize = 4_096;
/// How much of a checkpoint is in memory while its events are visited, unless
/// one of them is longer.
const VISITED_BYTES: u64 = if cfg!(test) { 64 } else { 8 << 20 };

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnitCheckpointKey {
    pub unit_id: String,
    /// The static input witness the schedule derived from the discovery plan;
    /// for a source-batch unit it equals the request's `context_fingerprint`.
    pub input_digest: String,
    pub execution_digest: String,
    pub root_digest: String,
    /// The worker-reported reference closure a package-bounded semantic unit
    /// was type-checked against, folded in at dispatch.  Absent for every
    /// other unit, whose key digest therefore stays what it was before the
    /// field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_digest: Option<String>,
    /// Web only, with `declaration_digest`: `input_digest` is then the
    /// witness-neutral context digest, and this field binds the lockfiles:
    /// the projection of the facts a semantic run read, as the worker
    /// reported it, or else the bytes of every witnessed lockfile.  Absent for
    /// every other unit, whose key digest is unchanged by these fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile_digest: Option<String>,
    /// Web only: `probes:` and the digest of the `node_modules` paths the run
    /// probed, as they are now, or `all:` and the digest of every installed
    /// declaration when the probes are unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_digest: Option<String>,
}

impl UnitCheckpointKey {
    fn digest(&self) -> Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    contract: String,
    key: UnitCheckpointKey,
    payload_digest: String,
    events: Vec<Value>,
}

#[cfg(test)]
#[derive(Serialize)]
struct CheckpointRef<'a> {
    contract: &'static str,
    key: &'a UnitCheckpointKey,
    payload_digest: String,
    events: &'a [Value],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointHeader {
    contract: String,
    key: UnitCheckpointKey,
    payload_digest: String,
    #[allow(dead_code)]
    events: [serde::de::IgnoredAny; 0],
}

#[derive(Deserialize)]
struct EventKindOnly<'a> {
    #[serde(default, borrow)]
    event: Option<Cow<'a, str>>,
}

/// Where the events that a unit returned are stored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredEvents {
    pub key: UnitCheckpointKey,
    pub payload_digest: String,
    pub count: u64,
}

impl StoredEvents {
    /// Whether the checkpoint file still holds the events. Reads the file, but
    /// parses nothing.
    pub(crate) fn are_unchanged(&self, checkpoints: &UnitCheckpointStore) -> bool {
        checkpoints
            .holds_payload(&self.key, &self.payload_digest)
            .unwrap_or(false)
    }

    /// Calls `visit` with the JSON texts of the events, some at a time and in
    /// order. Fails, possibly after the last call, when the checkpoint has
    /// changed.
    pub(crate) fn visit(
        &self,
        checkpoints: &UnitCheckpointStore,
        visit: impl FnMut(&[&str]) -> Result<()>,
    ) -> Result<()> {
        self.visit_in(&checkpoints.checkpoint_path(&self.key)?, checkpoints, visit)
    }

    fn visit_in(
        &self,
        path: &Path,
        checkpoints: &UnitCheckpointStore,
        visit: impl FnMut(&[&str]) -> Result<()>,
    ) -> Result<()> {
        let events = checkpoints
            .open_compact(path, &self.key, &self.payload_digest)?
            .context("the checkpoint holds something else")?;
        visit_array(events, &self.payload_digest, visit)
    }
}

/// Verified events read from a checkpoint file.
pub(crate) enum RawCheckpointEvents {
    /// Compact JSON byte buffer whose array of events matches
    /// `payload_digest`.
    RawArray { bytes: Vec<u8>, events: JsonArray },
    /// Fallback materialized events (e.g. non-compact formatted JSON).
    Values(Vec<Value>),
}

impl RawCheckpointEvents {
    #[cfg(test)]
    fn raw_elements(&self) -> Option<impl Iterator<Item = Result<&[u8]>>> {
        match self {
            Self::RawArray { bytes, events } => Some(
                events
                    .elements
                    .iter()
                    .map(|element| Ok(&bytes[element.clone()])),
            ),
            Self::Values(_) => None,
        }
    }
}

/// Where a JSON array and its elements stand in a text.
pub(crate) struct JsonArray {
    range: Range<usize>,
    pub(crate) elements: Vec<Range<usize>>,
}

pub(crate) struct UnitCheckpointStore {
    directory: PathBuf,
    max_bytes: usize,
}

/// A serialized stream that is invisible to checkpoint readers until its
/// Store ingestion succeeds. Dropping it removes the private temporary file.
pub(crate) struct StagedUnitCheckpoint {
    pub(crate) stored: StoredEvents,
    file: tempfile::NamedTempFile,
    target: PathBuf,
}

impl StagedUnitCheckpoint {
    pub(crate) fn events(&self) -> Box<StagedEvents> {
        Box::new(StagedEvents {
            stored: self.stored.clone(),
            path: self.file.path().to_owned(),
        })
    }
}

/// The events of a checkpoint that is neither committed nor dropped yet.
pub(crate) struct StagedEvents {
    stored: StoredEvents,
    path: PathBuf,
}

impl StagedEvents {
    /// Has the events stay readable, whatever becomes of the checkpoint. Takes
    /// neither room on the disk nor an open file.
    pub(crate) fn keep(self) -> Result<KeptEvents> {
        let directory = self.path.parent().context("the file has no directory")?;
        // A link that a killed scan leaves is removed like a result of another scan.
        let link = tempfile::Builder::new()
            .prefix(STORED_RESULT_PREFIX)
            .suffix(".json")
            .make_in(directory, |link| fs::hard_link(&self.path, link))?
            .into_temp_path();
        Ok(KeptEvents {
            stored: self.stored,
            link,
        })
    }
}

/// See [`StagedEvents::keep`].
pub(crate) struct KeptEvents {
    stored: StoredEvents,
    link: tempfile::TempPath,
}

impl KeptEvents {
    /// Calls `visit` with the JSON texts of the events, some at a time and in
    /// order.
    pub(crate) fn visit(
        &self,
        checkpoints: &UnitCheckpointStore,
        visit: impl FnMut(&[&str]) -> Result<()>,
    ) -> Result<()> {
        self.stored.visit_in(&self.link, checkpoints, visit)
    }
}

impl UnitCheckpointStore {
    /// Disposable planning hints. They never authorize output reuse: the
    /// planner rebuilds the plan and each resulting unit still validates its
    /// own input, execution and reference witnesses.
    pub(crate) fn read_refinements(
        &self,
        key: &str,
    ) -> Result<Option<Vec<crate::analysis_split::AnalysisSplitRefinement>>> {
        let path = self.directory.join(format!("refinements-{key}.json"));
        let limit = self.max_bytes.min(1024 * 1024);
        let Some(bytes) = read_checkpoint_file(&path, limit)? else {
            return Ok(None);
        };
        let Ok(value) = serde_json::from_slice::<RefinementCheckpoint>(&bytes) else {
            return Ok(None);
        };
        if value.contract != "depgraph-analysis-refinements-v1"
            || value.key != key
            || value.digest
                != format!(
                    "{:x}",
                    Sha256::digest(serde_json::to_vec(&value.refinements)?)
                )
        {
            return Ok(None);
        }
        Ok(Some(value.refinements))
    }

    pub(crate) fn write_refinements(
        &self,
        key: &str,
        refinements: &[crate::analysis_split::AnalysisSplitRefinement],
    ) -> Result<()> {
        let value = RefinementCheckpoint {
            contract: "depgraph-analysis-refinements-v1".to_owned(),
            key: key.to_owned(),
            digest: format!("{:x}", Sha256::digest(serde_json::to_vec(refinements)?)),
            refinements: refinements.to_vec(),
        };
        let bytes = serde_json::to_vec(&value)?;
        if bytes.len() > self.max_bytes.min(1024 * 1024) {
            return Ok(());
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(self.directory.join(format!("refinements-{key}.json")))
            .map_err(|error| error.error)?;
        self.prune()
    }

    pub fn open(store_path: &Path, max_bytes: usize) -> Result<Self> {
        let parent = store_path
            .parent()
            .context("Store has no parent directory")?;
        let parent = parent
            .canonicalize()
            .context("Store directory is unavailable")?;
        let name = store_path.file_name().context("Store has no file name")?;
        let identity = format!("{:x}", Sha256::digest(name.as_encoded_bytes()));
        let base = parent.join(".depgraph");
        ensure_directory(&base)?;
        let base = base.join("analysis-checkpoints-v1");
        ensure_directory(&base)?;
        let directory = base.join(identity);
        ensure_directory(&directory)?;
        Ok(Self {
            directory,
            max_bytes,
        })
    }

    /// A missing, truncated, mismatched, or modified checkpoint is a cache miss.
    /// Callers additionally validate semantic/protocol contracts before reuse.
    #[cfg(test)]
    pub fn read(&self, key: &UnitCheckpointKey) -> Result<Option<Vec<Value>>> {
        match self.read_raw(key)? {
            None => Ok(None),
            Some(RawCheckpointEvents::Values(events)) => Ok(Some(events)),
            Some(RawCheckpointEvents::RawArray { bytes, events }) => {
                Ok(serde_json::from_slice(&bytes[events.range]).ok())
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn read_raw(&self, key: &UnitCheckpointKey) -> Result<Option<RawCheckpointEvents>> {
        Ok(self.read_raw_with_digest(key)?.map(|(events, _)| events))
    }

    /// Reads and authenticates a checkpoint without materializing `Vec<Value>`
    /// when the file uses compact JSON formatting (the default writer format).
    /// Answers with the digest of the events, too.
    pub(crate) fn read_raw_with_digest(
        &self,
        key: &UnitCheckpointKey,
    ) -> Result<Option<(RawCheckpointEvents, String)>> {
        let path = self.checkpoint_path(key)?;
        let Some(bytes) = read_checkpoint_file(&path, self.max_bytes)? else {
            return Ok(None);
        };
        if let Some(events) = find_top_level_events(&bytes) {
            let mut header_bytes = Vec::with_capacity(bytes.len() - events.range.len() + 2);
            header_bytes.extend_from_slice(&bytes[..events.range.start]);
            header_bytes.extend_from_slice(b"[]");
            header_bytes.extend_from_slice(&bytes[events.range.end..]);
            if let Ok(header) = serde_json::from_slice::<CheckpointHeader>(&header_bytes) {
                if header.contract != CONTRACT || header.key != *key {
                    return Ok(None);
                }
                let raw_digest = format!("{:x}", Sha256::digest(&bytes[events.range.clone()]));
                if raw_digest == header.payload_digest {
                    if !complete_raw_stream(&bytes, &events.elements) {
                        return Ok(None);
                    }
                    let events = RawCheckpointEvents::RawArray { bytes, events };
                    return Ok(Some((events, raw_digest)));
                }
            }
        }
        let Ok(checkpoint) = serde_json::from_slice::<Checkpoint>(&bytes) else {
            return Ok(None);
        };
        if checkpoint.contract != CONTRACT
            || checkpoint.key != *key
            || checkpoint.payload_digest != payload_digest(&checkpoint.events)?
            || !complete_stream(&checkpoint.events)
        {
            return Ok(None);
        }
        let events = RawCheckpointEvents::Values(checkpoint.events);
        Ok(Some((events, checkpoint.payload_digest)))
    }

    /// Whether the checkpoint of `key` is the file that [`Self::stage_encoded`]
    /// writes for events with this digest. Reads the file, but parses nothing.
    pub(crate) fn holds_payload(
        &self,
        key: &UnitCheckpointKey,
        payload_digest: &str,
    ) -> Result<bool> {
        let Some(events) = self.open_compact(&self.checkpoint_path(key)?, key, payload_digest)?
        else {
            return Ok(false);
        };
        let mut hasher = Sha256::new();
        io::copy(
            &mut BufReader::with_capacity(1024 * 1024, events),
            &mut hasher,
        )?;
        Ok(format!("{:x}", hasher.finalize()) == payload_digest)
    }

    /// The array of events in the file at `path`, if the rest of it is what
    /// [`Self::stage_encoded`] writes for `key` and events with this digest.
    fn open_compact(
        &self,
        path: &Path,
        key: &UnitCheckpointKey,
        payload_digest: &str,
    ) -> Result<Option<io::Take<fs::File>>> {
        let Some((mut file, bytes)) = open_checkpoint(path, self.max_bytes)? else {
            return Ok(None);
        };
        let prefix = compact_prefix(key, payload_digest)?;
        let Some(events_bytes) = bytes.checked_sub(prefix.len() as u64 + 1) else {
            return Ok(None);
        };
        let mut observed_prefix = vec![0; prefix.len()];
        file.read_exact(&mut observed_prefix)?;
        let mut end = [0];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut end)?;
        if observed_prefix != prefix || end != *b"}" {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(prefix.len() as u64))?;
        Ok(Some(file.take(events_bytes)))
    }

    /// 検証で一致しなかった読み出し元を破棄する。並行する整理で既に消えた場合も成功。
    pub(crate) fn invalidate(&self, key: &UnitCheckpointKey) -> Result<()> {
        remove_if_present(&self.checkpoint_path(key)?)
            .context("failed to invalidate a stale analysis checkpoint")
    }

    /// Stage a supervisor-validated stream directly from compact [`WorkerEvents`]
    /// without materializing `Vec<Value>` or double-serializing for `payload_digest`.
    pub(crate) fn stage_encoded(
        &self,
        key: &UnitCheckpointKey,
        events: &WorkerEvents,
    ) -> Result<Option<StagedUnitCheckpoint>> {
        let staged = self.write_staged(key, events)?;
        if let Some(staged) = &staged {
            staged.file.as_file().sync_all()?;
        }
        Ok(staged)
    }

    /// Like [`Self::stage_encoded`], but the file may be cut or lost if the
    /// system crashes.
    fn write_staged(
        &self,
        key: &UnitCheckpointKey,
        events: &WorkerEvents,
    ) -> Result<Option<StagedUnitCheckpoint>> {
        let encoded = events.as_encoded();
        if !complete_stream_encoded(encoded) {
            bail!("cannot checkpoint an incomplete analysis unit");
        }
        // A digest always has the same length, so the events have their place in
        // the file while theirs is computed.
        let placeholder = compact_prefix(key, &payload_digest_encoded(&[]))?;
        let events_bytes = encoded
            .iter()
            .fold(encoded.len().saturating_sub(1), |total, event| {
                total.saturating_add(event.as_json().len())
            });
        let total_bytes = placeholder
            .len()
            .saturating_add(events_bytes)
            .saturating_add(3);
        if total_bytes > self.max_bytes {
            return Ok(None);
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        let write_events = || -> Result<()> {
            let mut writer = BufWriter::with_capacity(64 * 1024, file.as_file_mut());
            writer.write_all(&placeholder)?;
            writer.write_all(b"[")?;
            for (index, event) in encoded.iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                writer.write_all(event.as_json().as_bytes())?;
            }
            writer.write_all(b"]}")?;
            writer.flush()?;
            Ok(())
        };
        let (digest, written) = depgraph_protocol::parallel::both(
            encoded.len(),
            || payload_digest_encoded(encoded),
            write_events,
        );
        written?;
        file.rewind()?;
        file.write_all(&compact_prefix(key, &digest)?)?;
        let target = self.checkpoint_path(key)?;
        Ok(Some(StagedUnitCheckpoint {
            stored: StoredEvents {
                key: key.clone(),
                payload_digest: digest,
                count: encoded.len() as u64,
            },
            file,
            target,
        }))
    }

    /// Stores what the unit returned in the scan, for the next scan to compare
    /// with. No unit has the key of the file, so the events never stand for a
    /// run. No other scan has it either: the events hold the ID of their scan,
    /// and a scan that fails must not replace those of the last completed one.
    /// `None` when they are too large.
    pub(crate) fn store_result(
        &self,
        scan_id: &str,
        unit_id: &str,
        events: &WorkerEvents,
    ) -> Result<Option<StoredEvents>> {
        let key = UnitCheckpointKey {
            unit_id: format!("{STORED_RESULT_UNIT}{unit_id}"),
            input_digest: scan_id.to_owned(),
            execution_digest: String::new(),
            root_digest: String::new(),
            reference_digest: None,
            lockfile_digest: None,
            declaration_digest: None,
        };
        // Every reader checks the digest, so the file need not reach the disk.
        let Some(staged) = self.write_staged(&key, events)? else {
            return Ok(None);
        };
        let stored = staged.stored.clone();
        self.commit_without_prune(staged)?;
        Ok(Some(stored))
    }

    /// Stage a supervisor-validated stream without making it reusable yet.
    #[cfg(test)]
    pub fn stage(
        &self,
        key: &UnitCheckpointKey,
        events: &[Value],
    ) -> Result<Option<StagedUnitCheckpoint>> {
        if !complete_stream(events) {
            bail!("cannot checkpoint an incomplete analysis unit");
        }
        let checkpoint = CheckpointRef {
            contract: CONTRACT,
            key,
            payload_digest: payload_digest(events)?,
            events,
        };
        let bytes = serde_json::to_vec(&checkpoint)?;
        if bytes.len() > self.max_bytes {
            return Ok(None);
        }
        // Tempfiles stay on the same filesystem; persist replaces one complete
        // generation atomically. A concurrent reader sees either generation.
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        let target = self.checkpoint_path(key)?;
        Ok(Some(StagedUnitCheckpoint {
            stored: StoredEvents {
                key: key.clone(),
                payload_digest: checkpoint.payload_digest,
                count: events.len() as u64,
            },
            file,
            target,
        }))
    }

    /// Publish only after Store has accepted the complete unit atomically.
    #[cfg(test)]
    pub fn commit(&self, staged: StagedUnitCheckpoint) -> Result<()> {
        self.commit_without_prune(staged)?;
        self.prune()?;
        Ok(())
    }

    /// Publish atomically while allowing multi-unit callers to batch directory
    /// pruning once at the end of a scan.
    pub(crate) fn commit_without_prune(&self, staged: StagedUnitCheckpoint) -> Result<()> {
        staged
            .file
            .persist(staged.target)
            .map_err(|error| error.error)?;
        Ok(())
    }

    #[cfg(test)]
    fn write(&self, key: &UnitCheckpointKey, events: &[Value]) -> Result<bool> {
        let Some(staged) = self.stage(key, events)? else {
            return Ok(false);
        };
        self.commit(staged)?;
        Ok(true)
    }

    /// Checkpoints (with refinements) and the side files that index them are
    /// pruned separately, oldest first, each within its own limits, so side
    /// files never evict checkpoints.
    pub(crate) fn prune(&self) -> Result<()> {
        let mut checkpoints = Vec::new();
        let mut side_files = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            let Some(stem) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| !stem.starts_with(STORED_RESULT_PREFIX))
                .filter(|_| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
            else {
                continue;
            };
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                continue;
            }
            let group = if SIDE_FILE_PREFIXES
                .iter()
                .any(|prefix| stem.starts_with(prefix))
            {
                &mut side_files
            } else {
                &mut checkpoints
            };
            group.push((metadata.modified()?, path, metadata.len()));
        }
        let max_total = (self.max_bytes as u64).saturating_mul(8);
        remove_oldest(checkpoints, MAX_ENTRIES, max_total)?;
        // A checkpoint has up to four side files (two lockfile read indexes,
        // a probe index and a key record).
        remove_oldest(side_files, 4 * MAX_ENTRIES, max_total)
    }
}

/// Removes a file, which another scan may have removed already.
fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// Drops the checkpoints that no longer count when it goes out of scope. That
/// is once all are written, and none is read any more.
pub(crate) struct PruneGuard(pub Arc<UnitCheckpointStore>);

impl Drop for PruneGuard {
    fn drop(&mut self) {
        if let Err(error) = self.0.prune() {
            tracing::warn!(%error, "analysis checkpoint directory could not be pruned");
        }
    }
}

fn remove_oldest(
    mut entries: Vec<(std::time::SystemTime, PathBuf, u64)>,
    max_count: usize,
    max_total: u64,
) -> Result<()> {
    entries.sort();
    let mut count = entries.len();
    let mut total = entries
        .iter()
        .fold(0_u64, |total, (_, _, size)| total.saturating_add(*size));
    for (_, path, size) in entries {
        if count <= max_count && total <= max_total {
            break;
        }
        remove_if_present(&path)?;
        total = total.saturating_sub(size);
        count -= 1;
    }
    Ok(())
}

/// The lockfile reads of a stored checkpoint of a witness-neutral key: the
/// latest one, or the one stored for given lockfile bytes.
/// It names which facts a later scan must project to find that checkpoint;
/// it proves nothing by itself, because the checkpoint key binds the
/// projection and every reuse re-validates the replayed stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LockfileReadIndex {
    pub contract: String,
    pub key: UnitCheckpointKey,
    /// The worker's read set: an array of read identifiers, or `"*"`.
    pub reads: Value,
    /// Digest of the lockfile bytes the stored run observed.
    pub lockfile_bytes_digest: String,
    /// The worker's projection of those bytes over `reads`.
    pub projection: String,
}

pub(crate) const LOCKFILE_READ_INDEX_CONTRACT: &str = "depgraph-lockfile-read-index-v1";
const SIDE_FILE_MAX_BYTES: usize = 4 * 1024 * 1024;
const SIDE_FILE_PREFIXES: [&str; 3] = ["lockfile-reads-", "node-modules-probes-", "unit-key-"];
/// The names of the files of [`UnitCheckpointStore::store_result`]. The next
/// scan removes those that no record of a completed scan names.
const STORED_RESULT_PREFIX: &str = "returned-";
/// What stands before the unit ID in their keys.
const STORED_RESULT_UNIT: &str = "returned:";
/// There is one such file for all checkpoints. Without the extension of a
/// checkpoint, it is neither listed as one nor pruned.
const COMPLETED_SCAN_FILE: &str = "completed-scan";
/// It has up to about 2 KiB for each unit.
const COMPLETED_SCAN_MAX_BYTES: usize = 64 * 1024 * 1024;

/// The `node_modules` paths the last stored runs of a witness-neutral key
/// probed, most recent first.  Like [`LockfileReadIndex`] it only names what
/// a later scan must re-read to find a checkpoint: the key binds the digest
/// of those paths as they are, so a list proves nothing by itself.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeIndex {
    pub contract: String,
    pub key: UnitCheckpointKey,
    pub probes: Vec<Vec<String>>,
}

pub(crate) const PROBE_INDEX_CONTRACT: &str = "depgraph-node-modules-probe-index-v1";
/// Probe lists kept per key, so returning to an earlier `node_modules` state
/// finds that state's checkpoint again.
pub(crate) const MAX_PROBE_LISTS: usize = 4;

impl UnitCheckpointStore {
    fn lockfile_index_path(&self, key: &UnitCheckpointKey) -> Result<PathBuf> {
        Ok(self
            .directory
            .join(format!("lockfile-reads-{}.json", key.digest()?)))
    }

    fn probe_index_path(&self, key: &UnitCheckpointKey) -> Result<PathBuf> {
        Ok(self
            .directory
            .join(format!("node-modules-probes-{}.json", key.digest()?)))
    }

    /// Like [`Self::read_lockfile_index`]: anything unusable is absent.
    pub(crate) fn read_probe_index(&self, key: &UnitCheckpointKey) -> Option<ProbeIndex> {
        self.read_side_file::<ProbeIndex>(&self.probe_index_path(key).ok()?)
            .ok()
            .flatten()
            .filter(|index| index.contract == PROBE_INDEX_CONTRACT && index.key == *key)
    }

    pub(crate) fn write_probe_index(&self, index: &ProbeIndex) -> Result<()> {
        self.write_side_file(&self.probe_index_path(&index.key)?, index)
    }

    /// Whether a checkpoint file exists for `key`; reading it still
    /// authenticates the content.
    pub(crate) fn contains(&self, key: &UnitCheckpointKey) -> bool {
        self.checkpoint_path(key)
            .is_ok_and(|path| fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()))
    }

    /// A missing, oversized, malformed or mismatched index is absent; the
    /// next committed run of the unit replaces it.
    pub(crate) fn read_lockfile_index(
        &self,
        key: &UnitCheckpointKey,
    ) -> Result<Option<LockfileReadIndex>> {
        Ok(self
            .read_side_file::<LockfileReadIndex>(&self.lockfile_index_path(key)?)?
            .filter(|index| {
                index.contract == LOCKFILE_READ_INDEX_CONTRACT
                    && index.key == *key
                    && valid_lockfile_reads(&index.reads)
            }))
    }

    pub(crate) fn write_lockfile_index(&self, index: &LockfileReadIndex) -> Result<()> {
        self.write_side_file(&self.lockfile_index_path(&index.key)?, index)
    }

    fn unit_key_record_path(&self, unit_id: &str) -> PathBuf {
        self.directory.join(format!(
            "unit-key-{:x}.json",
            Sha256::digest(unit_id.as_bytes())
        ))
    }

    /// The key parts of the unit's last committed checkpoint, if readable.
    pub(crate) fn read_unit_key_record(&self, unit: &str) -> Option<UnitKeyRecord> {
        self.read_side_file::<UnitKeyRecord>(&self.unit_key_record_path(unit))
            .ok()
            .flatten()
            .filter(|record| record.contract == UNIT_KEY_RECORD_CONTRACT && record.unit == unit)
    }

    pub(crate) fn write_unit_key_record(&self, record: &UnitKeyRecord) -> Result<()> {
        self.write_side_file(&self.unit_key_record_path(&record.unit), record)
    }

    fn checkpoint_path(&self, key: &UnitCheckpointKey) -> Result<PathBuf> {
        let is_result = key.unit_id.starts_with(STORED_RESULT_UNIT);
        let prefix = if is_result { STORED_RESULT_PREFIX } else { "" };
        let name = format!("{prefix}{}.json", key.digest()?);
        Ok(self.directory.join(name))
    }

    /// Removes every file of [`Self::store_result`] but those of `kept`.
    pub(crate) fn remove_results_except<'a>(
        &self,
        kept: impl IntoIterator<Item = &'a UnitCheckpointKey>,
    ) -> Result<()> {
        let kept = kept
            .into_iter()
            .map(|key| self.checkpoint_path(key))
            .collect::<Result<BTreeSet<_>>>()?;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let is_result = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(STORED_RESULT_PREFIX));
            if is_result && !kept.contains(&entry.path()) {
                remove_if_present(&entry.path())?;
            }
        }
        Ok(())
    }

    fn completed_scan_path(&self) -> PathBuf {
        self.directory.join(COMPLETED_SCAN_FILE)
    }

    /// The record of the scan before, unless a part of it is missing or changed.
    pub(crate) fn read_completed_scan(&self) -> Option<CompletedScanRecord> {
        let sealed: SealedScanRecord<CompletedScanRecord> = self
            .read_side_file_up_to(COMPLETED_SCAN_MAX_BYTES, &self.completed_scan_path())
            .ok()??;
        let digest = json_digest(&sealed.record).ok()?;
        (digest == sealed.digest).then_some(sealed.record)
    }

    pub(crate) fn write_completed_scan(&self, record: &CompletedScanRecord) -> Result<()> {
        self.write_side_file_up_to(
            COMPLETED_SCAN_MAX_BYTES,
            &self.completed_scan_path(),
            &SealedScanRecord {
                digest: json_digest(record)?,
                record,
            },
        )
    }

    fn read_side_file<T: serde::de::DeserializeOwned>(&self, path: &Path) -> Result<Option<T>> {
        self.read_side_file_up_to(SIDE_FILE_MAX_BYTES, path)
    }

    fn read_side_file_up_to<T: serde::de::DeserializeOwned>(
        &self,
        limit: usize,
        path: &Path,
    ) -> Result<Option<T>> {
        let limit = self.max_bytes.min(limit);
        Ok(
            read_checkpoint_file(path, limit)?
                .and_then(|bytes| serde_json::from_slice(&bytes).ok()),
        )
    }

    fn write_side_file(&self, path: &Path, value: &impl Serialize) -> Result<()> {
        self.write_side_file_up_to(SIDE_FILE_MAX_BYTES, path, value)
    }

    fn write_side_file_up_to(
        &self,
        limit: usize,
        path: &Path,
        value: &impl Serialize,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > self.max_bytes.min(limit) {
            return Ok(());
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    }
}

/// What the last committed checkpoint of an execution unit was keyed by.
/// It only explains a later miss; no checkpoint is found through it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnitKeyRecord {
    pub contract: String,
    /// The plan unit, stage and chunk position (`<unit>:<stage>:<index>`);
    /// otherwise the execution unit.
    pub unit: String,
    pub key: UnitCheckpointKey,
    pub parts: BTreeMap<String, String>,
}

pub(crate) const UNIT_KEY_RECORD_CONTRACT: &str = "depgraph-unit-key-record-v1";

/// Why a unit with a checkpoint key ran instead of replaying: each input
/// kind whose part differs from the last committed checkpoint's, then each
/// differing key field (`execution`: worker, toolchain, configuration or
/// profile plan; `root`; `references`; `lockfile-reads`; `declarations`).  `context` is the rest of the input digest (files
/// the plan parts do not name, such as a same-adapter file a unit with an
/// unknown dependency is keyed by); it is named only when no part differs.
/// `no-previous-checkpoint` means nothing was recorded for the unit, and
/// `checkpoint-unavailable` an unchanged key whose checkpoint is gone or
/// unusable.
pub(crate) fn rerun_reasons(
    previous: Option<&UnitKeyRecord>,
    key: &UnitCheckpointKey,
    parts: &BTreeMap<String, String>,
) -> Vec<String> {
    let Some(previous) = previous else {
        return vec!["no-previous-checkpoint".into()];
    };
    let mut reasons = previous
        .parts
        .keys()
        .chain(parts.keys())
        .filter(|name| previous.parts.get(*name) != parts.get(*name))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    for (name, changed) in [
        (
            "execution",
            previous.key.execution_digest != key.execution_digest,
        ),
        ("root", previous.key.root_digest != key.root_digest),
        (
            "references",
            previous.key.reference_digest != key.reference_digest,
        ),
        (
            "lockfile-reads",
            previous.key.lockfile_digest != key.lockfile_digest,
        ),
        (
            "declarations",
            previous.key.declaration_digest != key.declaration_digest,
        ),
    ] {
        if changed {
            reasons.push(name.into());
        }
    }
    if reasons.is_empty() && previous.key.input_digest != key.input_digest {
        reasons.push("context".into());
    }
    if reasons.is_empty() {
        reasons.push("checkpoint-unavailable".into());
    }
    reasons
}

/// The worker reports reads as sorted, unique `label\0key` strings, or `"*"`.
pub(crate) fn valid_lockfile_reads(reads: &Value) -> bool {
    match reads {
        Value::String(all) => all == "*",
        Value::Array(items) => {
            items.len() <= 100_000
                && items.iter().all(|item| {
                    item.as_str()
                        .is_some_and(|read| read.contains('\0') && read.len() <= 8_192)
                })
                && items
                    .windows(2)
                    .all(|pair| pair[0].as_str() < pair[1].as_str())
        }
        _ => false,
    }
}

/// A record with the digest of its JSON. A field that is lost would otherwise
/// read as its default.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SealedScanRecord<R> {
    digest: String,
    record: R,
}

fn json_digest(value: &impl Serialize) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RefinementCheckpoint {
    contract: String,
    key: String,
    digest: String,
    refinements: Vec<crate::analysis_split::AnalysisSplitRefinement>,
}

/// A cache directory that one scan shares across the units of one adapter.
///
/// `go list -export` of a package-bounded unit compiles the export data of
/// every dependency it references; without a shared cache each unit of the
/// same module recompiles the same dependencies.  Web units of one workspace
/// read the same context files; without a shared cache each unit prepares
/// them again.  The cache is acceleration
/// data for one scan only: it is created beside the checkpoints of the Store
/// (or in the system temporary directory when the Store has no directory or
/// lies inside the scan root, which the Go worker rejects), it is private to
/// the process, and it is removed when the scan's execution ends.
pub(crate) struct ScanBuildCache {
    /// Tells other scans that the directory is in use. It is released before the
    /// directory is removed, which Windows needs.
    _in_use: Option<fs::File>,
    directory: tempfile::TempDir,
}

impl ScanBuildCache {
    /// Open a fresh Go build cache outside `root`.  Returns `None` when no
    /// admissible directory exists; the worker then keeps its private cache.
    pub fn open(store_path: Option<&Path>, root: &Path) -> Option<Self> {
        Self::open_named("go-build-cache", store_path, root)
    }

    /// Open a fresh cache for the Web units, like [`Self::open`]. Without it
    /// each unit prepares its context files itself.
    pub fn open_web(store_path: Option<&Path>, root: &Path) -> Option<Self> {
        let mut cache = Self::open_named(WEB_SCAN_CACHE, store_path, root)?;
        let in_use = fs::File::create_new(cache.path().join(IN_USE_FILE)).ok()?;
        if let Err(error) = in_use.try_lock() {
            tracing::debug!(%error, "the Web scan cache is not marked as in use");
        }
        cache._in_use = Some(in_use);
        remove_abandoned_web_caches(cache.path());
        Some(cache)
    }

    fn open_named(name: &str, store_path: Option<&Path>, root: &Path) -> Option<Self> {
        let root = root.canonicalize().ok()?;
        let mut bases = Vec::new();
        if let Some(parent) = store_path
            .and_then(Path::parent)
            .and_then(|parent| parent.canonicalize().ok())
        {
            let base = parent.join(".depgraph");
            if ensure_directory(&base).is_ok() {
                bases.push(base.join(format!("{name}-v1")));
            }
        }
        bases.push(std::env::temp_dir());
        bases.into_iter().find_map(|base| {
            ensure_directory(&base).ok()?;
            let base = base.canonicalize().ok()?;
            // The worker refuses a cache inside the scan root and a path that
            // could be smuggled into a path-list variable.
            if base.starts_with(&root)
                || base
                    .to_str()
                    .is_none_or(|text| text.contains(PATH_LIST_SEPARATOR))
            {
                return None;
            }
            let prefix = scan_cache_prefix(name);
            let mut directory = tempfile::Builder::new();
            directory
                .prefix(&prefix)
                .rand_bytes(SCAN_CACHE_RANDOM_CHARS);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                directory.permissions(fs::Permissions::from_mode(0o700));
            }
            let directory = directory.tempdir_in(&base).ok()?;
            Some(Self {
                _in_use: None,
                directory,
            })
        })
    }

    pub fn path(&self) -> &Path {
        self.directory.path()
    }
}

const WEB_SCAN_CACHE: &str = "web-scan-cache";
const IN_USE_FILE: &str = "in-use";
/// Long enough that nobody gives another directory such a name.
const SCAN_CACHE_RANDOM_CHARS: usize = 16;

fn scan_cache_prefix(name: &str) -> String {
    format!("depgraph-{name}-")
}

/// A scan that is killed cannot remove its directory, so later scans remove the
/// ones beside their `own`.  That can be the system temporary directory, which
/// other users and programs share.
fn remove_abandoned_web_caches(own: &Path) {
    let (Some(base), Ok(own)) = (own.parent(), fs::symlink_metadata(own)) else {
        return;
    };
    for entry in fs::read_dir(base).into_iter().flatten().flatten() {
        if is_web_scan_cache(&entry.file_name())
            && entry
                .metadata()
                .is_ok_and(|metadata| is_old_directory_of_same_user(&metadata, &own))
            && is_left_unused(&entry.path())
            && let Err(error) = remove_marked_directory(&entry.path())
        {
            tracing::debug!(%error, "abandoned Web scan cache could not be removed");
        }
    }
}

fn is_web_scan_cache(directory_name: &std::ffi::OsStr) -> bool {
    directory_name
        .to_str()
        .and_then(|name| name.strip_prefix(&scan_cache_prefix(WEB_SCAN_CACHE)))
        .is_some_and(|random| {
            random.len() == SCAN_CACHE_RANDOM_CHARS
                && random.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

fn is_old_directory_of_same_user(metadata: &fs::Metadata, own: &fs::Metadata) -> bool {
    const ABANDONED_AFTER: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
    #[cfg(unix)]
    let is_same_user = {
        use std::os::unix::fs::MetadataExt;
        metadata.uid() == own.uid()
    };
    // The temporary directory of Windows belongs to one user.
    #[cfg(not(unix))]
    let is_same_user = own.is_dir();
    is_same_user
        && metadata.is_dir()
        && metadata
            .modified()
            .is_ok_and(|time| time.elapsed().is_ok_and(|age| age > ABANDONED_AFTER))
}

/// Whether a scan marked the directory as in use and has ended since. A
/// directory without the mark can be of another program, and where files cannot
/// be locked a scan may still run, so both stay.
fn is_left_unused(directory: &Path) -> bool {
    let mark = directory.join(IN_USE_FILE);
    fs::symlink_metadata(&mark).is_ok_and(|metadata| metadata.is_file())
        // A network file system locks only a file that is open for writing.
        && fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(mark)
            .is_ok_and(|file| file.try_lock().is_ok())
}

/// Remove the mark last, so that a later scan can go on when this stops halfway.
fn remove_marked_directory(directory: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else if entry.file_name() != IN_USE_FILE {
            fs::remove_file(entry.path())?;
        }
    }
    fs::remove_dir_all(directory)
}

#[cfg(windows)]
const PATH_LIST_SEPARATOR: char = ';';
#[cfg(not(windows))]
const PATH_LIST_SEPARATOR: char = ':';

fn ensure_directory(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("analysis checkpoint directory must be a real directory");
    }
    Ok(())
}

/// The regular file at `path` with its length, unless there is none or it is
/// longer than `limit`. Something else in its place is not opened. It is an
/// error when the file is replaced or removed meanwhile.
fn open_checkpoint(path: &Path, limit: usize) -> Result<Option<(fs::File, u64)>> {
    let is_checkpoint =
        |metadata: &fs::Metadata| metadata.is_file() && metadata.len() <= limit as u64;
    match fs::symlink_metadata(path) {
        Ok(metadata) if is_checkpoint(&metadata) => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A pipe that has replaced the file meanwhile would wait for a writer.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    Ok(is_checkpoint(&metadata).then_some((file, metadata.len())))
}

/// The bytes of the file that [`open_checkpoint`] opens.
fn read_checkpoint_file(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    let Some((file, length)) = open_checkpoint(path, limit)? else {
        return Ok(None);
    };
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() <= limit).then_some(bytes))
}

/// A compact checkpoint file up to its array of events.
fn compact_prefix(key: &UnitCheckpointKey, payload_digest: &str) -> Result<Vec<u8>> {
    let mut prefix = Vec::with_capacity(512);
    prefix.extend_from_slice(br#"{"contract":"#);
    serde_json::to_writer(&mut prefix, CONTRACT)?;
    prefix.extend_from_slice(br#","key":"#);
    serde_json::to_writer(&mut prefix, key)?;
    prefix.extend_from_slice(br#","payload_digest":"#);
    serde_json::to_writer(&mut prefix, payload_digest)?;
    prefix.extend_from_slice(br#","events":"#);
    Ok(prefix)
}

/// Calls `visit` with the texts of the elements of a compact JSON array, some at
/// a time and in order. Fails, possibly after the last call, if it is no array
/// or has another digest than `payload_digest`.
fn visit_array(
    mut array: impl Read,
    payload_digest: &str,
    mut visit: impl FnMut(&[&str]) -> Result<()>,
) -> Result<()> {
    let mut hasher = Sha256::new();
    let mut text = Vec::new();
    loop {
        let read = Read::by_ref(&mut array)
            .take(VISITED_BYTES)
            .read_to_end(&mut text)?;
        hasher.update(&text[text.len() - read..]);
        // An element is complete once the character after it is there.
        let (elements, rest) = complete_elements(&text)?;
        visit(&elements)?;
        if read == 0 {
            ensure!(
                text[rest..] == *b"]" && format!("{:x}", hasher.finalize()) == payload_digest,
                "the checkpoint holds other events"
            );
            return Ok(());
        }
        text.drain(..rest);
    }
}

/// The first elements of a compact JSON array, whose `[` or next `,` is the
/// first byte of `text`, and the place of the byte after them. The last element
/// may be missing because `text` ends in it.
fn complete_elements(text: &[u8]) -> Result<(Vec<&str>, usize)> {
    let mut elements = Vec::new();
    let mut end = 0;
    while matches!(text.get(end), Some(b'[' | b','))
        && let Some(next) = skip_json_value(text, end + 1)
        && next < text.len()
    {
        elements.push(std::str::from_utf8(&text[end + 1..next])?);
        end = next;
    }
    Ok((elements, end))
}

fn payload_digest(events: &[Value]) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(events)?)))
}

fn payload_digest_encoded(events: &[EncodedEvent]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"[");
    for (index, event) in events.iter().enumerate() {
        if index > 0 {
            hasher.update(b",");
        }
        hasher.update(event.as_json().as_bytes());
    }
    hasher.update(b"]");
    format!("{:x}", hasher.finalize())
}

fn complete_stream(events: &[Value]) -> bool {
    events.first().and_then(|event| event["event"].as_str()) == Some("scan_started")
        && events.last().and_then(|event| event["event"].as_str()) == Some("scan_completed")
}

fn complete_stream_encoded(events: &[EncodedEvent]) -> bool {
    events.first().and_then(EncodedEvent::name) == Some("scan_started")
        && events.last().and_then(EncodedEvent::name) == Some("scan_completed")
}

fn complete_raw_stream(bytes: &[u8], elements: &[Range<usize>]) -> bool {
    let is_event = |element: Option<&Range<usize>>, name: &str| {
        element.is_some_and(|element| {
            serde_json::from_slice::<EventKindOnly<'_>>(&bytes[element.clone()])
                .is_ok_and(|value| value.event.as_deref() == Some(name))
        })
    };
    is_event(elements.first(), "scan_started") && is_event(elements.last(), "scan_completed")
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn skip_json_string(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    let mut index = pos + 1;
    loop {
        index += plain_length(bytes.get(index..)?);
        index += match bytes.get(index)? {
            b'"' => return Some(index + 1),
            b'\\' => 2,
            _ => 1,
        };
    }
}

/// The JSON array that starts at `start`, with nothing of its elements checked
/// but where they end.
fn json_array(bytes: &[u8], start: usize) -> Option<JsonArray> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let mut elements = Vec::new();
    let mut pos = skip_ws(bytes, start + 1);
    if bytes.get(pos) != Some(&b']') {
        loop {
            let end = skip_json_value(bytes, pos)?;
            elements.push(pos..end);
            pos = skip_ws(bytes, end);
            match bytes.get(pos)? {
                b',' => pos = skip_ws(bytes, pos + 1),
                b']' => break,
                _ => return None,
            }
        }
    }
    Some(JsonArray {
        range: start..pos + 1,
        elements,
    })
}

fn skip_json_value(bytes: &[u8], pos: usize) -> Option<usize> {
    let pos = skip_ws(bytes, pos);
    match *bytes.get(pos)? {
        b'"' => skip_json_string(bytes, pos),
        b'{' | b'[' => {
            let mut depth = 1_usize;
            let mut index = pos + 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'"' => index = skip_json_string(bytes, index)?,
                    b'{' | b'[' => {
                        depth += 1;
                        index += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        index += 1;
                        if depth == 0 {
                            return Some(index);
                        }
                    }
                    _ => index += 1,
                }
            }
            None
        }
        _ => {
            let mut index = pos;
            while index < bytes.len()
                && !matches!(
                    bytes[index],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                )
            {
                index += 1;
            }
            (index > pos).then_some(index)
        }
    }
}

fn find_top_level_events(bytes: &[u8]) -> Option<JsonArray> {
    let mut pos = skip_ws(bytes, 0);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut events = None;
    loop {
        pos = skip_ws(bytes, pos);
        if bytes.get(pos) == Some(&b'}') {
            pos += 1;
            break;
        }
        let key_start = pos;
        let key_end = skip_json_string(bytes, key_start)?;
        pos = skip_ws(bytes, key_end);
        if bytes.get(pos) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws(bytes, pos + 1);
        let value_end = if &bytes[key_start..key_end] == br#""events""# {
            if events.is_some() {
                return None;
            }
            events.insert(json_array(bytes, value_start)?).range.end
        } else {
            skip_json_value(bytes, value_start)?
        };
        pos = skip_ws(bytes, value_end);
        match bytes.get(pos) {
            Some(&b',') => pos += 1,
            Some(&b'}') => {
                pos += 1;
                break;
            }
            _ => return None,
        }
    }
    if skip_ws(bytes, pos) != bytes.len() {
        return None;
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key() -> UnitCheckpointKey {
        UnitCheckpointKey {
            unit_id: "go:service".into(),
            input_digest: "input".into(),
            execution_digest: "toolchain".into(),
            root_digest: "root".into(),
            reference_digest: None,
            lockfile_digest: None,
            declaration_digest: None,
        }
    }

    #[test]
    fn side_files_do_not_evict_checkpoints() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("scan.sqlite"), 1 << 20)?;
        let checkpoint = store.directory.join(format!("{}.json", "a".repeat(64)));
        fs::write(&checkpoint, "{}")?;
        let filetime = |path: &Path, seconds: u64| -> Result<()> {
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            fs::File::options()
                .write(true)
                .open(path)?
                .set_modified(time)?;
            Ok(())
        };
        filetime(&checkpoint, 1)?;
        for index in 0..=MAX_ENTRIES {
            let side = store.directory.join(format!("unit-key-{index:064x}.json"));
            fs::write(&side, "{}")?;
            filetime(&side, 2)?;
        }
        store.prune()?;
        assert!(
            checkpoint.is_file(),
            "the oldest checkpoint survives side files"
        );
        Ok(())
    }

    #[test]
    fn a_stored_result_is_visited_in_order_and_only_if_intact() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("scan.sqlite"), 1 << 20)?;
        // Some events are longer than one read, and some reads end in one.
        let event =
            |name: &str, length| json!({"event": name, "text": "],\"\u{3042}".repeat(length)});
        let events = std::iter::once(event("scan_started", 0))
            .chain((0..18).map(|index| event("custom", index * 3)))
            .chain([event("scan_completed", 1)])
            .collect::<Vec<_>>();
        let result = WorkerEvents::from(events.clone());
        let stored = store
            .store_result("scan", "python:.", &result)?
            .context("the result was not stored")?;
        // Another scan that returns the same does not replace it.
        let other = store
            .store_result("other", "python:.", &result)?
            .context("the result was not stored")?;
        assert_ne!(other.key, stored.key);
        store.remove_results_except([&stored.key])?;
        assert!(store.contains(&stored.key) && !store.contains(&other.key));
        assert_eq!(stored.count, 20);
        let mut visited = Vec::new();
        let mut visits = 0;
        stored.visit(&store, |texts| {
            visits += 1;
            for text in texts {
                visited.push(serde_json::from_str::<Value>(text)?);
            }
            Ok(())
        })?;
        assert!(visits > 1);
        assert_eq!(visited, events);

        let path = store.checkpoint_path(&stored.key)?;
        let text = fs::read_to_string(&path)?;
        fs::write(&path, text.replacen("custom", "forged", 1))?;
        assert!(stored.visit(&store, |_| Ok(())).is_err());
        fs::remove_file(&path)?;
        assert!(stored.visit(&store, |_| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn only_elements_with_a_byte_after_them_are_complete() -> Result<()> {
        let of = |text: &'static str| complete_elements(text.as_bytes());
        assert_eq!(
            of("[1,\"a,]\",{\"b\":[2]}]")?,
            (vec!["1", "\"a,]\"", "{\"b\":[2]}"], 18)
        );
        assert_eq!(of("[1,22")?, (vec!["1"], 2));
        assert_eq!(of(",22")?, (vec![], 0));
        assert_eq!(of("[]")?, (vec![], 0));
        assert_eq!(of("")?, (vec![], 0));
        Ok(())
    }

    #[test]
    fn a_miss_names_the_changed_parts_of_the_last_committed_key() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("scan.sqlite"), 1 << 20)?;
        let parts = |lockfiles: &str, sources: &str| {
            BTreeMap::from([
                ("lockfiles".to_owned(), lockfiles.to_owned()),
                ("sources".to_owned(), sources.to_owned()),
            ])
        };
        assert_eq!(
            rerun_reasons(
                store.read_unit_key_record("go:service").as_ref(),
                &key(),
                &parts("a", "a")
            ),
            ["no-previous-checkpoint"]
        );
        store.write_unit_key_record(&UnitKeyRecord {
            contract: UNIT_KEY_RECORD_CONTRACT.into(),
            unit: "go:service".into(),
            key: key(),
            parts: parts("a", "a"),
        })?;
        let previous = store.read_unit_key_record("go:service");
        assert!(previous.is_some());
        assert!(store.read_unit_key_record("go:other").is_none());
        let reasons = |key: &UnitCheckpointKey, parts: &BTreeMap<String, String>| {
            rerun_reasons(previous.as_ref(), key, parts)
        };
        assert_eq!(reasons(&key(), &parts("b", "a")), ["lockfiles"]);
        assert_eq!(reasons(&key(), &parts("b", "b")), ["lockfiles", "sources"]);
        let worker = UnitCheckpointKey {
            execution_digest: "other".into(),
            lockfile_digest: Some("projection".into()),
            ..key()
        };
        assert_eq!(
            reasons(&worker, &parts("a", "a")),
            ["execution", "lockfile-reads"]
        );
        let context = UnitCheckpointKey {
            input_digest: "other".into(),
            ..key()
        };
        assert_eq!(reasons(&context, &parts("a", "a")), ["context"]);
        assert_eq!(
            reasons(&key(), &parts("a", "a")),
            ["checkpoint-unavailable"]
        );
        // An unreadable record is treated as absent.
        fs::write(store.unit_key_record_path("go:service"), "{")?;
        assert!(store.read_unit_key_record("go:service").is_none());
        Ok(())
    }

    fn events() -> Vec<Value> {
        vec![
            json!({"event":"scan_started"}),
            json!({"event":"scan_completed"}),
        ]
    }

    #[test]
    fn refinement_hints_are_atomic_bounded_and_reject_changed_payloads() -> Result<()> {
        use crate::analysis_split::{AnalysisResplitTrigger, AnalysisSplitRefinement};
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("store"), 4096)?;
        let refinements = vec![AnalysisSplitRefinement {
            execution_unit_id: "unit-a".into(),
            trigger: AnalysisResplitTrigger::WorkerMemory,
        }];
        assert_eq!(store.read_refinements("key-a")?, None);
        store.write_refinements("key-a", &refinements)?;
        assert_eq!(store.read_refinements("key-a")?, Some(refinements.clone()));
        assert_eq!(store.read_refinements("key-b")?, None);
        let path = store.directory.join("refinements-key-a.json");
        let mut value: Value = serde_json::from_slice(&fs::read(&path)?)?;
        value["refinements"][0]["execution_unit_id"] = json!("unit-b");
        fs::write(&path, serde_json::to_vec(&value)?)?;
        assert_eq!(store.read_refinements("key-a")?, None);
        fs::write(&path, b"{")?;
        assert_eq!(store.read_refinements("key-a")?, None);
        fs::write(&path, vec![b' '; 4097])?;
        assert_eq!(store.read_refinements("key-a")?, None);
        let small = UnitCheckpointStore::open(&temp.path().join("small"), 1)?;
        small.write_refinements("key-a", &refinements)?;
        assert_eq!(small.read_refinements("key-a")?, None);
        Ok(())
    }

    #[test]
    fn reference_digest_extends_the_key_without_moving_existing_checkpoints() -> Result<()> {
        // Keys of units that bind no reference closure keep the digest they
        // had before the field existed, so their checkpoint files stay valid.
        let legacy = json!({"unit_id":"go:service","input_digest":"input",
            "execution_digest":"toolchain","root_digest":"root"});
        assert_eq!(
            key().digest()?,
            format!("{:x}", Sha256::digest(serde_json::to_vec(&legacy)?))
        );
        assert_eq!(serde_json::from_value::<UnitCheckpointKey>(legacy)?, key());
        let bound = UnitCheckpointKey {
            reference_digest: Some("closure-a".into()),
            ..key()
        };
        assert_ne!(bound.digest()?, key().digest()?);
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("store"), 4096)?;
        assert!(store.write(&bound, &events())?);
        assert_eq!(store.read(&bound)?, Some(events()));
        assert_eq!(store.read(&key())?, None);
        assert_eq!(
            store.read(&UnitCheckpointKey {
                reference_digest: Some("closure-b".into()),
                ..key()
            })?,
            None
        );
        Ok(())
    }

    #[test]
    fn staged_output_is_not_reusable_until_accepted_and_committed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("store"), 4096)?;
        let staged = store.stage(&key(), &events())?.unwrap();
        assert_eq!(store.read(&key())?, None);
        drop(staged);
        assert_eq!(store.read(&key())?, None);
        assert_eq!(fs::read_dir(&store.directory)?.count(), 0);
        store.commit(store.stage(&key(), &events())?.unwrap())?;
        assert_eq!(store.read(&key())?, Some(events()));
        Ok(())
    }

    #[test]
    fn survives_reopen_and_rejects_changed_inputs_and_tampering() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("scan.sqlite");
        let store = UnitCheckpointStore::open(&path, 4096)?;
        assert!(store.write(&key(), &events())?);
        let store = UnitCheckpointStore::open(&path, 4096)?;
        assert_eq!(store.read(&key())?, Some(events()));
        let mut changed = key();
        changed.input_digest = "changed dependency".into();
        assert_eq!(store.read(&changed)?, None);
        let file = store.directory.join(format!("{}.json", key().digest()?));
        let mut stored: Value = serde_json::from_slice(&fs::read(&file)?)?;
        stored["events"][0]["injected"] = json!(true);
        fs::write(file, serde_json::to_vec(&stored)?)?;
        assert_eq!(store.read(&key())?, None);
        Ok(())
    }

    #[test]
    fn incomplete_and_oversized_results_are_never_committed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("store"), 32)?;
        assert!(store.write(&key(), &events()[..1]).is_err());
        assert!(!store.write(&key(), &events())?);
        assert_eq!(store.read(&key())?, None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_checkpoint_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::os::unix::fs::symlink(outside.path(), temp.path().join(".depgraph"))?;
        assert!(UnitCheckpointStore::open(&temp.path().join("store"), 4096).is_err());
        Ok(())
    }

    /// The shared build cache lives beside the checkpoints of a Store outside
    /// the scan root, moves to the system temporary directory when the Store
    /// is inside the root (the worker would reject it), and disappears with
    /// the scan's execution.
    #[test]
    fn scan_build_cache_stays_outside_the_root_and_is_removed_on_drop() -> Result<()> {
        let store_dir = tempfile::tempdir()?;
        let root = tempfile::tempdir()?;
        let store_path = store_dir.path().join("scan.sqlite");
        let cache = ScanBuildCache::open(Some(&store_path), root.path()).expect("cache");
        let path = cache.path().to_path_buf();
        assert!(path.starts_with(store_dir.path().canonicalize()?.join(".depgraph")));
        assert!(!path.starts_with(root.path().canonicalize()?));
        assert!(path.is_dir());
        drop(cache);
        assert!(!path.exists());

        let inside = ScanBuildCache::open(Some(&root.path().join("scan.sqlite")), root.path())
            .expect("fallback cache");
        assert!(!inside.path().starts_with(root.path().canonicalize()?));
        assert!(
            inside
                .path()
                .starts_with(std::env::temp_dir().canonicalize()?)
        );
        assert!(ScanBuildCache::open(None, root.path()).is_some());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn web_scan_cache_removes_the_directories_that_killed_scans_left() -> Result<()> {
        let store_dir = tempfile::tempdir()?;
        let root = tempfile::tempdir()?;
        let store_path = store_dir.path().join("scan.sqlite");
        let two_days = std::time::Duration::from_secs(2 * 24 * 60 * 60);
        // Without a Store the cache is in the system temporary directory.
        for store_path in [Some(store_path.as_path()), None] {
            let make_old = |directory: &Path| -> Result<()> {
                fs::write(directory.join("source.json"), "{}")?;
                let old = std::time::SystemTime::now() - two_days;
                Ok(fs::File::open(directory)?.set_modified(old)?)
            };
            let running = ScanBuildCache::open_web(store_path, root.path()).expect("cache");
            make_old(running.path())?;
            let ScanBuildCache {
                _in_use: lock,
                directory: killed,
            } = ScanBuildCache::open_web(store_path, root.path()).expect("cache");
            // A child of another test can have inherited the file.
            lock.expect("a lock").unlock()?;
            let killed = killed.keep();
            make_old(&killed)?;
            let base = running.path().parent().expect("a parent");
            let unrelated = [
                "depgraph-web-scan-cache-of-mine-",
                "depgraph-go-build-cache-",
                // The name of a cache, but no scan marked it.
                "depgraph-web-scan-cache-",
            ]
            .map(|prefix| {
                tempfile::Builder::new()
                    .prefix(prefix)
                    .rand_bytes(SCAN_CACHE_RANDOM_CHARS)
                    .tempdir_in(base)
            });

            for unrelated in &unrelated {
                make_old(unrelated.as_ref().expect("a directory").path())?;
            }
            let next = ScanBuildCache::open_web(store_path, root.path()).expect("cache");
            assert!(!killed.exists());
            assert!(next.path().is_dir());
            // A suspended scan writes nothing for long.
            assert!(running.path().join("source.json").is_file());
            for unrelated in &unrelated {
                let unrelated = unrelated.as_ref().expect("a directory").path();
                assert!(unrelated.join("source.json").is_file());
            }
        }
        Ok(())
    }

    #[test]
    fn a_scan_record_that_has_lost_a_field_is_not_read() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&directory.path().join("graph.db"), 1024 * 1024)?;
        let record: CompletedScanRecord = serde_json::from_value(json!({
            "contract": "contract", "inputs": {"all": "all", "setup": "setup"},
            "snapshot_id": "snapshot", "results": {"unit": "digest"}, "stored_results": {},
            "checkpoints": {"unit": {
                "events": {"key": key(), "payload_digest": "digest", "count": 2},
                "is_partial": true,
                "include_targets": [
                    {"source": "src/lib.rs", "specifier": "page.html", "is_resolved": true},
                ],
            }},
        }))?;
        store.write_completed_scan(&record)?;
        assert_eq!(store.read_completed_scan(), Some(record));

        let path = store.completed_scan_path();
        let written: Value = serde_json::from_slice(&fs::read(&path)?)?;
        for field in ["include_targets", "is_partial"] {
            let mut changed = written.clone();
            let known = changed["record"]["checkpoints"]["unit"].as_object_mut();
            assert!(known.is_some_and(|known| known.remove(field).is_some()));
            fs::write(&path, serde_json::to_vec(&changed)?)?;
            assert_eq!(store.read_completed_scan(), None, "{field}");
        }
        Ok(())
    }

    // A pipe that nobody writes to would block whoever opens it.
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_place_of_a_file_is_not_opened() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&directory.path().join("graph.db"), 1024 * 1024)?;
        for path in [store.checkpoint_path(&key())?, store.completed_scan_path()] {
            let is_made = std::process::Command::new("mkfifo").arg(path).status()?;
            assert!(is_made.success());
        }
        let (sender, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let is_held = store.holds_payload(&key(), "digest").ok();
            let is_absent = store.read_raw(&key()).is_ok_and(|events| events.is_none());
            let _ = sender.send((is_held, is_absent, store.read_completed_scan()));
        });
        let observed = finished.recv_timeout(std::time::Duration::from_secs(30))?;
        assert_eq!(observed, (Some(false), true, None));
        Ok(())
    }

    #[test]
    fn a_payload_is_held_only_while_the_file_has_the_same_bytes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&directory.path().join("graph.db"), 1024 * 1024)?;
        let staged = store
            .stage_encoded(&key(), &events().into())?
            .context("not staged")?;
        let digest = staged.stored.payload_digest.clone();
        let path = staged.target.clone();
        assert!(!store.holds_payload(&key(), &digest)?);
        store.commit_without_prune(staged)?;
        assert!(store.holds_payload(&key(), &digest)?);
        assert_eq!(
            store
                .read_raw_with_digest(&key())?
                .map(|(_, digest)| digest),
            Some(digest.clone())
        );
        assert!(!store.holds_payload(&key(), &"0".repeat(64))?);

        let bytes = fs::read(&path)?;
        let mut other_event = bytes.clone();
        *other_event.iter_mut().nth_back(3).context("no event")? ^= 1;
        let mut other_key = bytes.clone();
        other_key[60] ^= 1;
        for changed in [
            other_event,
            other_key,
            [&bytes[..], b"\n"].concat(),
            bytes[..bytes.len() - 1].to_vec(),
            b"{}".to_vec(),
        ] {
            fs::write(&path, changed)?;
            assert!(!store.holds_payload(&key(), &digest)?);
        }
        Ok(())
    }

    #[test]
    fn stage_encoded_matches_stage_byte_for_byte_and_roundtrips_read_raw() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_values =
            UnitCheckpointStore::open(&temp.path().join("values.sqlite"), 64 * 1024)?;
        let store_encoded =
            UnitCheckpointStore::open(&temp.path().join("encoded.sqlite"), 64 * 1024)?;
        let sample = vec![
            json!({"event":"scan_started","scan_id":"s1","note":"quote \" and \\ slash"}),
            json!({
                "event":"node_upsert",
                "node":{"id":"file:a","nested":{"b":[1,2,{"events":"ignored"}]},"ok":true}
            }),
            json!({"event":"scan_completed","scan_id":"s1"}),
        ];
        let mut worker_events = WorkerEvents::default();
        for event in &sample {
            worker_events.push_value(event);
        }

        let staged_values = store_values
            .stage(&key(), &sample)?
            .expect("value stage must fit");
        store_values.commit(staged_values)?;
        let staged_encoded = store_encoded
            .stage_encoded(&key(), &worker_events)?
            .expect("encoded stage must fit");
        store_encoded.commit(staged_encoded)?;

        let filename = format!("{}.json", key().digest()?);
        let bytes_values = fs::read(store_values.directory.join(&filename))?;
        let bytes_encoded = fs::read(store_encoded.directory.join(&filename))?;
        assert_eq!(bytes_encoded, bytes_values);

        let raw = store_encoded
            .read_raw(&key())?
            .expect("compact checkpoint must read");
        let RawCheckpointEvents::RawArray { .. } = &raw else {
            panic!("compact checkpoint must take RawArray fast path");
        };
        let elements = raw
            .raw_elements()
            .expect("RawArray must yield element iterator")
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(elements.len(), sample.len());
        for (index, element) in elements.iter().enumerate() {
            let parsed: Value = serde_json::from_slice(element)?;
            assert_eq!(parsed, sample[index]);
        }

        // Non-compact pretty JSON still validates via the fallback path.
        let pretty = serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&bytes_encoded)?)?;
        fs::write(store_encoded.directory.join(&filename), pretty)?;
        let fallback = store_encoded
            .read_raw(&key())?
            .expect("pretty checkpoint must still validate");
        let RawCheckpointEvents::Values(fallback_events) = fallback else {
            panic!("pretty checkpoint must use Values fallback");
        };
        assert_eq!(fallback_events, sample);

        // Unknown header fields and malformed events with matching digest fail closed.
        let mut with_extra: Value = serde_json::from_slice(&bytes_encoded)?;
        with_extra["unexpected"] = json!(1);
        fs::write(
            store_encoded.directory.join(&filename),
            serde_json::to_vec(&with_extra)?,
        )?;
        assert!(store_encoded.read_raw(&key())?.is_none());

        let forged_events = br#"[{"event":"scan_started"},{invalid},{"event":"scan_completed"}]"#;
        let forged_digest = format!("{:x}", Sha256::digest(forged_events));
        let forged = format!(
            r#"{{"contract":{:?},"key":{},"payload_digest":{:?},"events":{}}}"#,
            CONTRACT,
            serde_json::to_string(&key())?,
            forged_digest,
            std::str::from_utf8(forged_events)?,
        );
        fs::write(store_encoded.directory.join(&filename), forged)?;
        assert_eq!(store_encoded.read(&key())?, None);
        Ok(())
    }
}
