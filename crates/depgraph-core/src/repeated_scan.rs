//! A scan has most of its graph in common with the scan before.
//!
//! The Store takes several times longer to write and check a graph than the
//! units take to return it from their checkpoints. So a scan notes, beside the
//! checkpoints, what each unit returned and which snapshot came of it. A later
//! scan holds the results of its units back. If its inputs and all results
//! equal the noted ones, the attempt is completed with the snapshot that the
//! Store already has. Otherwise the Store copies the graph of that snapshot
//! while the units run, and at the end takes from their results only what the
//! copy does not have. When neither works, for one because a unit failed, the
//! Store takes the results held back, and the rest as usual.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use depgraph_protocol::parallel::{both, map_ahead, map_few};
use depgraph_store::{GraphCopy, SealCheck, Store};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tokio::{task::yield_now, time::sleep};

use crate::{
    analysis_canonical::normalize_source_batch_profiles,
    analysis_checkpoint::{KeptEvents, StagedEvents, StoredEvents, UnitCheckpointStore},
    cache::ScanCachePlan,
    cancellation::CancellationToken,
    changed_records::{ChangedRecords, RecordId, ResultRecords},
    config::Config,
    known_checkpoint::{CheckpointNotes, KnownCheckpoint, UnitOutput, UnreadResult},
    worker::{EncodedEvent, WorkerEvents, WorkerFailureKind, WorkerOutput, repository},
};

/// Stands for the format of the record, and for what is noted of a result.
const CONTRACT: &str = "depgraph-completed-scan-v2";
/// Results that are read from the disk at a time.
const MAX_READERS: usize = 4;
/// How long a scan waits before it looks again whether the graph is copied.
const COPY_CHECK_INTERVAL: Duration = Duration::from_millis(10);
/// Results held back may take this much memory.
const MAX_HELD_BYTES: usize = 256 * 1024 * 1024;
/// The events of further ones go to files, so the rest is left for their logs.
const MAX_WHOLE_BYTES: usize = MAX_HELD_BYTES / 4 * 3;
/// A copy of the graph saves nothing once more than one record has changed for
/// this many events of the scan before.
const EVENTS_PER_CHANGED_RECORD: u64 = 4;

/// What a completed snapshot was built from.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompletedScanRecord {
    contract: String,
    inputs: ScanInputs,
    pub(crate) snapshot_id: String,
    /// The digest of the result of each unit, by unit ID.
    results: BTreeMap<String, String>,
    /// What the checkpoints hold that gave these results, by unit ID.
    pub(crate) checkpoints: CheckpointNotes,
    /// Where the results are that no checkpoint holds, by unit ID.
    pub(crate) stored_results: StoredResults,
}

impl CompletedScanRecord {
    /// What the unit returned.
    fn events_of(&self, unit_id: &str) -> Option<&StoredEvents> {
        let checkpoint = self.checkpoints.get(unit_id).map(|known| &known.events);
        checkpoint.or_else(|| self.stored_results.get(unit_id))
    }
}

/// Results that no checkpoint holds, by unit ID.
pub(crate) type StoredResults = BTreeMap<String, StoredEvents>;

/// What decides, besides the results of the units, which graph the Store holds
/// after a scan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanInputs {
    /// The digest of all of it.
    all: String,
    /// The digest of what decides which records the Store makes of a result:
    /// everything but the content of the repository, which decides only the
    /// results.
    setup: String,
}

impl ScanInputs {
    pub(crate) fn of(
        cache_plan: &ScanCachePlan,
        config: &Config,
        profile_plan_id: &str,
    ) -> Result<Self> {
        let digest =
            |inputs: Vec<u8>| -> String { format!("{:x}", Sha256::digest(inputs.as_slice())) };
        let syntax = &cache_plan.syntax;
        let mut setup = syntax.dimensions.clone();
        setup
            .remove("file_content")
            .context("the scan has no content digest")?;
        Ok(Self {
            all: digest(serde_json::to_vec(&(
                CONTRACT,
                &syntax.key,
                config,
                profile_plan_id,
            ))?),
            setup: digest(serde_json::to_vec(&(
                CONTRACT,
                env!("CARGO_PKG_VERSION"),
                setup,
                config,
            ))?),
        })
    }
}

/// Digest of what the Store makes of the events of one unit. `None` when the
/// events cannot be read, which their ingestion reports.
///
/// Two runs that differ only in the ID of their scan, or in what the Store
/// leaves out of a profile, such as the time that a loader took, have the same
/// digest.
pub(crate) fn result_digest(events: &WorkerEvents, scan_id: &str) -> Option<String> {
    let graph_event = |event: &EncodedEvent| event.kind().is_some();
    let mut control = events
        .as_encoded()
        .iter()
        .filter(|event| !graph_event(event))
        .map(|event| event.value().ok())
        .collect::<Option<Vec<Value>>>()?;
    normalize_source_batch_profiles(&mut control).ok()?;
    let mut hasher = Sha256::new();
    for event in &mut control {
        event.as_object_mut()?.remove("scan_id");
        hasher.update(event.to_string());
        hasher.update(b"\n");
    }
    map_ahead(
        events.as_encoded(),
        || (),
        |(), event| graph_event(event).then(|| digest_without_scan_id(event.as_json(), scan_id)),
        |digests| digests.flatten().for_each(|digest| hasher.update(digest)),
    );
    Some(format!("{:x}", hasher.finalize()))
}

fn digest_without_scan_id(event: &str, scan_id: &str) -> sha2::digest::Output<Sha256> {
    let mut hasher = Sha256::new();
    match event.split_once(scan_id) {
        Some((before, after)) => {
            hasher.update(before);
            hasher.update(b"\0");
            hasher.update(after);
        }
        None => hasher.update(event),
    }
    hasher.finalize()
}

/// A result that is held back. The output of one that is kept or in a file has no
/// events.
enum HeldResult {
    Memory(WorkerOutput),
    /// The events are those that its new checkpoint got.
    Kept(WorkerOutput, KeptEvents),
    File(WorkerOutput, NamedTempFile),
    Checkpoint(Box<UnreadResult>),
}

impl HeldResult {
    /// Holds `output`, or returns it when there is no room for its events.
    fn of(
        unit_id: &str,
        mut output: WorkerOutput,
        staged: Option<Box<StagedEvents>>,
        fits_memory: bool,
    ) -> Result<Self, WorkerOutput> {
        if fits_memory {
            return Ok(Self::Memory(output));
        }
        if let Some(Ok(events)) = staged.map(|staged| staged.keep()) {
            output.events = WorkerEvents::default();
            return Ok(Self::Kept(output, events));
        }
        match output.spill_events() {
            Ok(events) => Ok(Self::File(output, events)),
            Err(error) => {
                tracing::warn!(unit_id, %error, "a repeated result cannot be held back");
                Err(output)
            }
        }
    }

    /// Calls `visit` with the JSON texts of the events, some at a time and in
    /// order.
    fn visit(
        &self,
        checkpoints: &UnitCheckpointStore,
        mut visit: impl FnMut(&[&str]) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Memory(output) => visit(&output.events.texts()),
            Self::Kept(_, events) => events.visit(checkpoints, visit),
            Self::File(_, events) => WorkerEvents::visit_spilled(events, visit),
            Self::Checkpoint(unread) => unread.known.events.visit(checkpoints, visit),
        }
    }

    fn without_events(&self) -> WorkerOutput<repository::AdapterKind> {
        match self {
            Self::Memory(output) | Self::Kept(output, _) | Self::File(output, _) => {
                output.without_events()
            }
            // No worker ran.
            Self::Checkpoint(unread) => WorkerOutput::empty(unread.item.spec.adapter.into()),
        }
    }

    /// Its output with the events, or with an error if they cannot be read back.
    fn restore(self, checkpoints: &UnitCheckpointStore) -> UnitOutput {
        let (mut output, restored) = match self {
            Self::Memory(output) => (output, Ok(())),
            Self::Kept(mut output, events) => {
                let restored = events.visit(checkpoints, |events| {
                    events.iter().for_each(|json| output.events.push_json(json));
                    Ok(())
                });
                (output, restored)
            }
            Self::File(mut output, events) => {
                let restored = output.restore_events(events);
                (output, restored)
            }
            Self::Checkpoint(unread) => return UnitOutput::Unread(unread),
        };
        if let Err(error) = restored {
            output.events = WorkerEvents::default();
            output.error = Some(format!(
                "the unit's result could not be read back: {error:#}"
            ));
            output.failure_kind = Some(WorkerFailureKind::Other);
        }
        UnitOutput::Read(output, None)
    }
}

/// What a completed scan noted of itself.
pub(crate) struct ScanBefore {
    pub(crate) record: CompletedScanRecord,
    pub(crate) has_same_inputs: bool,
    checkpoints: Arc<UnitCheckpointStore>,
}

/// What the Python worker returned. The digest is `None` unless that is
/// complete.
pub(crate) struct PythonResult<'a> {
    pub(crate) unit_id: &'a str,
    pub(crate) output: &'a WorkerOutput<repository::AdapterKind>,
    pub(crate) digest: Option<&'a String>,
}

struct HeldUnit {
    unit_id: String,
    result: HeldResult,
    /// Whether the scan before had another result of the unit, or none.
    is_changed: bool,
}

/// A scan that so far has much of its graph in common with the scan before.
pub(crate) struct RepeatedScan {
    record: CompletedScanRecord,
    checkpoints: Arc<UnitCheckpointStore>,
    /// Whether the scan gets the snapshot of the scan before if it gets its
    /// results.
    is_repeat: bool,
    /// Runs while the scan does, and stops when the stored graph is of no use. A
    /// copy takes it over.
    seal_check: Option<SealCheck>,
    /// The stored graph with the ID of this scan, once this scan needs its own.
    copy: Option<GraphCopy>,
    /// In the order in which they came.
    held: VecDeque<HeldUnit>,
    held_bytes: usize,
}

impl RepeatedScan {
    pub(crate) fn new(before: ScanBefore, is_repeat: bool, seal_check: Option<SealCheck>) -> Self {
        Self {
            record: before.record,
            checkpoints: before.checkpoints,
            is_repeat,
            seal_check,
            copy: None,
            held: VecDeque::new(),
            held_bytes: 0,
        }
    }

    pub(crate) fn snapshot_id(&self) -> &str {
        &self.record.snapshot_id
    }

    pub(crate) fn checkpoint_notes(&self) -> &CheckpointNotes {
        &self.record.checkpoints
    }

    pub(crate) fn take_seal_check(&mut self) -> Option<SealCheck> {
        self.seal_check.take()
    }

    /// The digest of what the unit returned in the scan before.
    pub(crate) fn digest_of(&self, unit_id: &str) -> Option<&String> {
        self.record.results.get(unit_id)
    }

    /// Where the result of the unit is stored if it is that of the scan before
    /// and no checkpoint holds it.
    pub(crate) fn stored_result(&self, unit_id: &str, digest: &str) -> Option<&StoredEvents> {
        let is_same = self.record.results.get(unit_id).map(String::as_str) == Some(digest);
        let stored = self.record.stored_results.get(unit_id);
        stored.filter(|stored| is_same && self.checkpoints.contains(&stored.key))
    }

    /// Whether this scan gets the snapshot of the scan before, as `results` are
    /// all of its results.
    pub(crate) fn repeats_all(&self, results: &BTreeMap<String, String>) -> bool {
        self.is_repeat && self.record.results == *results
    }

    /// Starts to copy the stored graph once the scan needs one of its own.
    /// Answers `false` when it needs one and there can be no copy, so that
    /// nothing is gained by holding results back.
    ///
    /// While the copy is being made, `store` cannot write.
    pub(crate) fn has_copy_if_needed(&mut self, store: &Store, scan_id: &str) -> bool {
        let is_changed = |unit: &HeldUnit| unit.is_changed;
        if self.copy.is_some() || (self.is_repeat && !self.held.iter().any(is_changed)) {
            return true;
        }
        self.copy = store
            .start_graph_copy(scan_id, &self.record.snapshot_id, self.seal_check.take())
            .unwrap_or_else(|error| {
                tracing::warn!(scan_id, %error, "the stored graph cannot be copied");
                None
            });
        self.copy.is_some()
    }

    /// Gives up the copy of the stored graph and the check of its seal. The Store
    /// can write again, and the scan has no rows of the copy.
    pub(crate) fn drop_copy(&mut self, store: &mut Store) -> Result<()> {
        self.seal_check = None;
        if let Some(copy) = &mut self.copy {
            store.remove_graph_copy(copy)?;
        }
        self.copy = None;
        Ok(())
    }

    /// Like [`Self::drop_copy`], for a scan that stores nothing more. It ends as
    /// cancelled also when rows of the copy are left.
    pub(crate) fn drop_copy_of_cancelled(&mut self, store: &mut Store) {
        if let Err(error) = self.drop_copy(store) {
            tracing::warn!(%error, "a cancelled scan keeps rows of a copied graph");
        }
    }

    /// Holds a result back. Returns it when there is no room for it, or when the
    /// Store has to take all of it: `digest` is `None` for a result that is not
    /// complete, and what the unit returned before may be lost.
    pub(crate) fn hold(
        &mut self,
        unit_id: &str,
        output: UnitOutput,
        digest: Option<&str>,
        checkpoint: Option<&KnownCheckpoint>,
    ) -> Option<UnitOutput> {
        let Some(digest) = digest else {
            return Some(output);
        };
        let before = self.record.results.get(unit_id);
        let is_changed = before.is_none_or(|before| before != digest);
        // A new checkpoint with the same key takes the place of the earlier one.
        let is_kept = self.record.events_of(unit_id).is_some_and(|stored| {
            self.checkpoints.contains(&stored.key)
                && checkpoint.is_none_or(|new| new.events.key != stored.key)
        });
        if is_changed && before.is_some() && !is_kept {
            tracing::info!(unit_id, "the earlier result of the unit was not kept");
            return Some(output);
        }
        let result = match output {
            UnitOutput::Read(output, staged) => {
                let whole_bytes = self.held_bytes.saturating_add(output.memory_bytes());
                let fits_memory = whole_bytes <= MAX_WHOLE_BYTES;
                let held_bytes = if fits_memory {
                    whole_bytes
                } else {
                    self.held_bytes.saturating_add(output.log_bytes())
                };
                if held_bytes > MAX_HELD_BYTES {
                    return Some(UnitOutput::Read(output, staged));
                }
                match HeldResult::of(unit_id, output, staged, fits_memory) {
                    Ok(held) => {
                        self.held_bytes = held_bytes;
                        held
                    }
                    Err(output) => return Some(UnitOutput::Read(output, None)),
                }
            }
            UnitOutput::Unread(unread) => HeldResult::Checkpoint(unread),
        };
        self.held.push_back(HeldUnit {
            unit_id: unit_id.to_owned(),
            result,
            is_changed,
        });
        None
    }

    /// Gives the copied graph what is new in this scan. All results are held
    /// back but that of the Python worker, which runs last. `ingest` takes one
    /// result into the Store that it is given, and fails if that does not accept
    /// it.
    ///
    /// Answers whether the scan has its graph now. If not, as when it is
    /// cancelled, nothing is left of the copy.
    pub(crate) async fn finish_copy(
        &mut self,
        store: &mut Store,
        scan_id: &str,
        cancellation: &CancellationToken,
        python: Option<PythonResult<'_>>,
        ingest: impl FnMut(&mut Store, WorkerOutput<repository::AdapterKind>) -> Result<()>,
    ) -> Result<bool> {
        let is_updated = self
            .update_copy(store, scan_id, cancellation, python, ingest)
            .await
            .unwrap_or_else(|error| {
                let error = format!("{error:#}");
                tracing::warn!(scan_id, error, "the scan stores its graph anew");
                false
            });
        if is_updated {
            self.copy = None;
        } else if cancellation.is_cancelled() {
            self.drop_copy_of_cancelled(store);
        } else {
            self.drop_copy(store)?;
        }
        Ok(is_updated)
    }

    async fn update_copy(
        &mut self,
        store: &mut Store,
        scan_id: &str,
        cancellation: &CancellationToken,
        python: Option<PythonResult<'_>>,
        mut ingest: impl FnMut(&mut Store, WorkerOutput<repository::AdapterKind>) -> Result<()>,
    ) -> Result<bool> {
        let has_python_result = !matches!(python, Some(PythonResult { digest: None, .. }));
        if self.copy.is_none() || !has_python_result {
            return Ok(false);
        }
        let events = (self.record.results.keys())
            .filter_map(|unit_id| self.record.events_of(unit_id))
            .map(|stored| stored.count)
            .sum::<u64>();
        let limit = (events / EVENTS_PER_CHANGED_RECORD) as usize;
        let changed = self
            .changed_records(python.as_ref(), limit, cancellation)
            .await?;
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        if changed.len() > limit {
            tracing::info!(scan_id, limit, "most of the graph is new");
            return Ok(false);
        }
        let selected = self.select(&changed, scan_id, python.as_ref(), cancellation)?;
        let Some(selected) = selected else {
            return Ok(false);
        };
        yield_now().await;
        #[cfg(test)]
        if CANCELS_UPDATE.take() {
            cancellation.cancel();
        }
        let copy = self.copy.as_mut().context("there is no copy")?;
        while !copy.is_finished() && !cancellation.is_cancelled() {
            sleep(COPY_CHECK_INTERVAL).await;
        }
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut update = store.update_graph_copy(copy)?;
        update.remove(changed.sorted())?;
        for result in selected {
            ingest(update.store(), result)?;
            yield_now().await;
            if cancellation.is_cancelled() {
                return Ok(false);
            }
        }
        update.commit()?;
        tracing::info!(
            scan_id,
            changed = changed.len(),
            "the stored graph was updated"
        );
        #[cfg(test)]
        UPDATED_COPIES.set(UPDATED_COPIES.get() + 1);
        Ok(true)
    }

    /// The records that the results of this scan make up differently. Leaves some
    /// out if there are more than `limit`, or once the scan is cancelled.
    async fn changed_records(
        &self,
        python: Option<&PythonResult<'_>>,
        limit: usize,
        cancellation: &CancellationToken,
    ) -> Result<ChangedRecords> {
        let mut changed = ChangedRecords::default();
        for unit in self.held.iter().filter(|unit| unit.is_changed) {
            changed.extend(self.difference(&unit.unit_id, |after| {
                unit.result
                    .visit(&self.checkpoints, |events| after.add(events))
            })?);
            // The caller notices a cancellation only while this future waits.
            yield_now().await;
            if changed.len() > limit || cancellation.is_cancelled() {
                return Ok(changed);
            }
        }
        let changed_python =
            python.filter(|python| self.record.results.get(python.unit_id) != python.digest);
        if let Some(python) = changed_python {
            changed.extend(self.difference(python.unit_id, |after| {
                after.add(&python.output.events.texts())
            })?);
        }
        let units = (self.held.iter())
            .map(|unit| unit.unit_id.as_str())
            .chain(python.map(|python| python.unit_id))
            .collect::<BTreeSet<_>>();
        let results = self.record.results.keys();
        for removed in results.filter(|unit_id| !units.contains(unit_id.as_str())) {
            changed.extend(self.difference(removed, |_| Ok(()))?);
            yield_now().await;
            if changed.len() > limit || cancellation.is_cancelled() {
                break;
            }
        }
        Ok(changed)
    }

    /// The records of which the unit no longer says the same. `add_result` adds
    /// what it says now.
    fn difference(
        &self,
        unit_id: &str,
        add_result: impl FnOnce(&mut ResultRecords) -> Result<()>,
    ) -> Result<impl Iterator<Item = RecordId>> {
        let before = self.record.events_of(unit_id);
        let mut after = ResultRecords::default();
        let (before, added) = both(
            before.map_or(0, |stored| stored.count as usize),
            || self.records_before(unit_id),
            || add_result(&mut after),
        );
        added?;
        Ok(before?.difference(after))
    }

    /// What the Store has to take of each result, in the order in which they
    /// came. `None` once the scan is cancelled.
    fn select(
        &self,
        changed: &ChangedRecords,
        scan_id: &str,
        python: Option<&PythonResult<'_>>,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<WorkerOutput<repository::AdapterKind>>>> {
        let held = self.held.iter().collect::<Vec<_>>();
        let select_of = |unit: &&HeldUnit| {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let mut output = unit.result.without_events();
            unit.result.visit(&self.checkpoints, |events| {
                changed.select(events, scan_id, &mut output.events)
            })?;
            Ok(Some(output))
        };
        let selected = map_few(&held, MAX_READERS, select_of);
        let selected = selected.into_iter().collect::<Result<Option<Vec<_>>>>()?;
        let Some(mut selected) = selected else {
            return Ok(None);
        };
        if let Some(python) = python {
            let mut output = python.output.without_events();
            changed.select(&python.output.events.texts(), scan_id, &mut output.events)?;
            selected.push(output);
        }
        Ok(Some(selected))
    }

    /// What the unit returned in the scan before.
    fn records_before(&self, unit_id: &str) -> Result<ResultRecords> {
        let mut records = ResultRecords::default();
        if self.record.results.contains_key(unit_id) {
            let stored = self.record.events_of(unit_id);
            let stored =
                stored.with_context(|| format!("the earlier result of {unit_id} was not kept"))?;
            stored
                .visit(&self.checkpoints, |events| records.add(events))
                .with_context(|| format!("the earlier result of {unit_id}"))?;
        }
        Ok(records)
    }

    /// The last log of each adapter, and whether it was cut.
    pub(crate) fn into_logs(self) -> BTreeMap<&'static str, (String, bool)> {
        self.held
            .into_iter()
            .map(|unit| {
                let output = unit.result.without_events();
                let log = (output.stderr, output.stderr_truncated);
                (output.adapter.name(), log)
            })
            .collect()
    }

    pub(crate) fn into_unit_ids(self) -> BTreeSet<String> {
        self.held.into_iter().map(|unit| unit.unit_id).collect()
    }

    /// The first of the results held back, in the order in which they came.
    pub(crate) fn release_first(&mut self) -> Option<(String, UnitOutput)> {
        let unit = self.held.pop_front()?;
        Some((unit.unit_id, unit.result.restore(&self.checkpoints)))
    }
}

/// The scan before, if `snapshot_id` came of it and the Store makes of its
/// results what it made of them then. Also removes the results of other scans
/// that were stored to be compared with.
pub(crate) fn read_scan_before(
    checkpoints: &Arc<UnitCheckpointStore>,
    inputs: &ScanInputs,
    snapshot_id: Option<&str>,
) -> Option<ScanBefore> {
    let record = checkpoints.read_completed_scan();
    let kept = record
        .iter()
        .flat_map(|record| record.stored_results.values());
    if let Err(error) = checkpoints.remove_results_except(kept.map(|stored| &stored.key)) {
        tracing::warn!(%error, "stored results of earlier scans could not be removed");
    }
    let record = record.filter(|record| {
        record.contract == CONTRACT
            && record.inputs.setup == inputs.setup
            && Some(record.snapshot_id.as_str()) == snapshot_id
    })?;
    Some(ScanBefore {
        has_same_inputs: record.inputs == *inputs,
        record,
        checkpoints: Arc::clone(checkpoints),
    })
}

pub(crate) fn write_record(
    checkpoints: &UnitCheckpointStore,
    inputs: ScanInputs,
    snapshot_id: String,
    results: BTreeMap<String, String>,
    checkpoint_notes: CheckpointNotes,
    stored_results: StoredResults,
) -> Result<()> {
    checkpoints.write_completed_scan(&CompletedScanRecord {
        contract: CONTRACT.to_owned(),
        inputs,
        snapshot_id,
        results,
        checkpoints: checkpoint_notes,
        stored_results,
    })
}

#[cfg(test)]
thread_local! {
    static UPDATED_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CANCELS_UPDATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Has the next scan of this thread cancelled when it updates a copied graph,
/// after its last unit.
#[cfg(test)]
pub(crate) fn cancel_next_update() {
    CANCELS_UPDATE.set(true);
}

/// How often a scan of this thread kept a copied graph.
#[cfg(test)]
pub(crate) fn updated_copies() -> usize {
    UPDATED_COPIES.get()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::worker::AdapterKind;

    fn events(scan_id: &str, node_id: &str, type_check_ms: &str) -> WorkerEvents {
        let contract = "depgraph-analysis-unit-v2";
        let logical = depgraph_protocol::stable_id_from_value(
            "profile",
            &json!({
                "kind": "profile",
                "workspace": "go-analysis-unit-v2-logical",
                "parts": ["base", "unit", "typed"],
            }),
        );
        let common = |event: &str| {
            json!({
                "event": event, "protocol_version": "1.0", "scan_id": scan_id,
                "adapter": "go", "adapter_version": "0.1.0", "seq": 1,
            })
        };
        let mut profile = common("profile_declared");
        profile["profile"] = json!({
            "id": "wire", "language": "go",
            "properties": {
                "analysis_unit_contract": contract,
                "analysis_base_profile_id": "base",
                "analysis_unit_id": "unit",
                "analysis_stage": "typed",
                "analysis_logical_profile_id": logical,
                "go_loader_type_check_ms": type_check_ms,
            },
        });
        let mut node = common("node_upsert");
        node["node"] = json!({"id": node_id, "kind": "file"});
        vec![
            common("scan_started"),
            profile,
            node,
            common("scan_completed"),
        ]
        .into()
    }

    fn output(events: WorkerEvents) -> WorkerOutput {
        WorkerOutput {
            adapter: AdapterKind::Go,
            events,
            stderr: "log".into(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        }
    }

    #[test]
    fn a_digest_tells_apart_only_what_the_store_keeps() {
        let digest = |scan_id: &str, node_id: &str, type_check_ms: &str| {
            result_digest(&events(scan_id, node_id, type_check_ms), scan_id)
                .expect("the events are valid")
        };
        let first = digest("scan-1", "node", "3");
        assert_eq!(digest("scan-2", "node", "3"), first);
        assert_eq!(digest("scan-1", "node", "41"), first);
        assert_ne!(digest("scan-1", "other", "3"), first);
    }

    /// A scan in which unit `b` returned something with the digest `digest`.
    fn scan_before(directory: &Path, stored_results: StoredResults) -> Result<ScanBefore> {
        let checkpoints = UnitCheckpointStore::open(&directory.join("s.db"), 1 << 20)?;
        Ok(ScanBefore {
            record: CompletedScanRecord {
                contract: CONTRACT.into(),
                inputs: ScanInputs {
                    all: "inputs".into(),
                    setup: "setup".into(),
                },
                snapshot_id: "snapshot".into(),
                results: BTreeMap::from([("b".into(), "digest".into())]),
                checkpoints: CheckpointNotes::new(),
                stored_results,
            },
            has_same_inputs: true,
            checkpoints: Arc::new(checkpoints),
        })
    }

    #[test]
    fn a_result_is_held_only_while_the_earlier_one_can_be_read() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let result = || {
            let mut nodes = events("scan", "node", "3").to_values();
            nodes.retain(|event| event["event"] == "node_upsert");
            UnitOutput::Read(output(nodes.into()), None)
        };
        let stored = |scan_id: &str| -> Result<StoredEvents> {
            let stream = json!([{"event": "scan_started"}, {"event": "scan_completed"}]);
            let stream: Vec<Value> = serde_json::from_value(stream)?;
            let stored = scan_before(directory.path(), StoredResults::new())?
                .checkpoints
                .store_result(scan_id, "b", &stream.into())?;
            stored.context("the result was not stored")
        };
        let note = |events: StoredEvents| -> Result<KnownCheckpoint> {
            Ok(serde_json::from_value(
                json!({"events": events, "is_partial": false}),
            )?)
        };
        let before = stored("before")?;
        let kept = StoredResults::from([("b".into(), before.clone())]);
        let mut scan = RepeatedScan::new(scan_before(directory.path(), kept)?, true, None);
        let replacing = note(before)?;
        let other = note(stored("after")?)?;
        assert!(
            scan.hold("b", result(), Some("new"), Some(&replacing))
                .is_some()
        );
        assert!(
            scan.hold("b", result(), Some("digest"), Some(&replacing))
                .is_none()
        );
        assert!(
            scan.hold("b", result(), Some("new"), Some(&other))
                .is_none()
        );

        let changed = ChangedRecords::default();
        let cancellation = CancellationToken::new();
        let selected = scan.select(&changed, "scan", None, &cancellation)?;
        assert_eq!(selected.map(|selected| selected.len()), Some(2));
        cancellation.cancel();
        let selected = scan.select(&changed, "scan", None, &cancellation)?;
        assert!(selected.is_none());

        Ok(())
    }

    #[test]
    fn a_result_is_read_back_whatever_becomes_of_its_checkpoint() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let scan_of = || -> Result<RepeatedScan> {
            let before = scan_before(directory.path(), StoredResults::new())?;
            let mut scan = RepeatedScan::new(before, true, None);
            // Nothing fits in memory.
            scan.held_bytes = MAX_WHOLE_BYTES;
            Ok(scan)
        };
        let stream = json!([{"event": "scan_started"}, {"event": "scan_completed"}]);
        let stream = WorkerEvents::from(serde_json::from_value::<Vec<Value>>(stream)?);
        let key = serde_json::from_value(json!({
            "unit_id": "b", "input_digest": "", "execution_digest": "", "root_digest": "",
        }))?;
        let is_kept = |scan: &RepeatedScan| matches!(scan.held[0].result, HeldResult::Kept(..));
        let hold = |scan: &mut RepeatedScan| -> Result<_> {
            let staged = (scan.checkpoints.stage_encoded(&key, &stream)?)
                .context("the result was not staged")?;
            let result = UnitOutput::Read(output(stream.clone()), Some(staged.events()));
            let to_ingest = scan.hold("b", result, Some("digest"), None);
            assert!(to_ingest.is_none() && is_kept(scan));
            Ok(staged)
        };
        let release = |scan: &mut RepeatedScan| match scan.release_first() {
            Some((_, UnitOutput::Read(output, None))) => (output.events, output.error),
            _ => (WorkerEvents::default(), Some("no result".into())),
        };

        // Not committed yet, dropped, and committed and then removed.
        let mut scan = scan_of()?;
        let staged = hold(&mut scan)?;
        assert_eq!(release(&mut scan), (stream.clone(), None));
        drop(staged);
        drop(hold(&mut scan)?);
        assert_eq!(release(&mut scan), (stream.clone(), None));
        let staged = hold(&mut scan)?;
        scan.checkpoints.commit_without_prune(staged)?;
        scan.checkpoints.invalidate(&key)?;
        assert_eq!(release(&mut scan), (stream.clone(), None));
        // Nothing is left of any.
        let files = directory.path().join(".depgraph/analysis-checkpoints-v1");
        for of_store in fs::read_dir(files)? {
            assert_eq!(fs::read_dir(of_store?.path())?.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn results_held_back_come_out_unchanged_and_in_order() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let before = scan_before(directory.path(), StoredResults::new())?;
        let mut scan = RepeatedScan::new(before, true, None);
        let small = events("scan", "node", "3");
        let hold = |scan: &mut RepeatedScan, unit_id: &str, digest: Option<&str>| {
            let result = UnitOutput::Read(output(small.clone()), None);
            scan.hold(unit_id, result, digest, None).is_none()
        };
        // An incomplete result, and one whose predecessor is lost.
        assert!(!hold(&mut scan, "a", None));
        assert!(!hold(&mut scan, "b", Some("other")));

        assert!(hold(&mut scan, "b", Some("digest")));
        // The rest goes through a file.
        scan.held_bytes = MAX_WHOLE_BYTES;
        assert!(hold(&mut scan, "a", Some("new")));
        let is_spilled = |unit: &HeldUnit| matches!(unit.result, HeldResult::File(..));
        assert_eq!(
            scan.held.iter().map(is_spilled).collect::<Vec<_>>(),
            [false, true]
        );
        let held = std::iter::from_fn(|| scan.release_first())
            .map(|held| match held {
                (unit_id, UnitOutput::Read(output, _)) => {
                    Ok((unit_id, output.events, output.stderr))
                }
                (unit_id, UnitOutput::Unread(_)) => anyhow::bail!("{unit_id} is not read"),
            })
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(
            held,
            [
                ("b".to_owned(), small.clone(), "log".to_owned()),
                ("a".to_owned(), small, "log".to_owned()),
            ]
        );
        Ok(())
    }

    #[test]
    fn the_logs_of_results_in_files_are_held_in_memory_too() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let before = scan_before(directory.path(), StoredResults::new())?;
        let mut scan = RepeatedScan::new(before, true, None);
        // Two more logs fit, whatever the events take.
        scan.held_bytes = MAX_HELD_BYTES - 2 * "log".len();
        let held = ["b", "a", "c"].map(|unit| {
            let result = UnitOutput::Read(output(events("scan", "node", "3")), None);
            scan.hold(unit, result, Some("digest"), None).is_none()
        });
        assert_eq!(held, [true, true, false]);
        assert_eq!(scan.held_bytes, MAX_HELD_BYTES);
        let is_spilled = |unit: &HeldUnit| matches!(unit.result, HeldResult::File(..));
        assert!(scan.held.iter().all(is_spilled));
        Ok(())
    }
}
