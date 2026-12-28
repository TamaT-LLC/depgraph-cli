//! A bounded executor shared by CLI, MCP and daemon scans.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{BufWriter, Write},
    panic::resume_unwind,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use depgraph_protocol::parallel::joined;
use depgraph_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{mpsc, oneshot},
    task::{JoinError, JoinSet, LocalKey},
};

use crate::analysis_read_witness::{
    ReadWitnessState, bind_declarations, lockfile_bound, refresh_index, stage,
};
use crate::{
    analysis_checkpoint::{
        PruneGuard, ScanBuildCache, StagedUnitCheckpoint, StoredEvents, UNIT_KEY_RECORD_CONTRACT,
        UnitCheckpointKey, UnitCheckpointStore, UnitKeyRecord, rerun_reasons,
    },
    analysis_slots::UnitSlots,
    analysis_unit_diagnosis::{
        AnalysisUnitDiagnosis, CheckpointReusability, checkpoint_disposition,
        diagnose_worker_events, is_partial_go_checkpoint, partial_semantic_checkpoint,
    },
    cache::ToolFingerprintMemo,
    cancellation::CancellationToken,
    config::{Config, ScanConfig},
    known_checkpoint::{KnownCheckpoint, KnownCheckpoints, UnitOutput, UnreadResult},
    repository_inventory::{InventoryFilter, SCAN_FILTER},
    results_ahead::{FinishedEvents, ResultsAhead},
    rust_unit_inputs::{include_targets, includes_are_unchanged},
    scan::ScanCacheMode,
    worker::{
        AdapterKind, ArrivingEvents, GO_BUILD_CACHE_ENV, KeptWorkers, LargeStreams,
        WEB_SCAN_CACHE_ENV, WorkerEvents, WorkerOutput, WorkerSpec, WorkerUnitInput,
        execute_worker_unit, replay_analysis_checkpoint_raw,
    },
};

/// There is no deadline for the aggregate queue. Worker deadlines, output
/// budgets and process-tree cancellation apply separately to each work item.
pub(crate) struct AnalysisWorkItem {
    pub unit_id: String,
    pub request: Option<Value>,
    pub checkpoint_key: Option<UnitCheckpointKey>,
    pub spec: WorkerSpec,
    /// Present when the checkpoint key binds what the worker read of the
    /// installed declarations and lockfiles (Web).
    pub read_witness: Option<ReadWitness>,
    /// The plan's input parts behind `checkpoint_key`, recorded with a
    /// stored checkpoint so a later miss can name what changed.  Empty for
    /// units without plan parts.  Input validation reads the external Go
    /// modules from it.
    pub key_parts: BTreeMap<String, String>,
}

/// A Web unit whose checkpoint key holds the witness-neutral context digest.
///
/// The key's `declaration_digest` and `lockfile_digest` bind what the run
/// read (see `analysis_read_witness`).  The request keeps the full context
/// fingerprint, so the ledger and coverage are those of an ordinary run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReadWitness {
    /// Digest of the witnessed lockfiles' paths and bytes in this scan.
    pub lockfile_bytes_digest: String,
    /// Digest of every installed declaration in this scan.
    pub declarations_digest: String,
    /// A semantic run whose worker reports the lockfile facts it read.
    pub lockfile_reads: bool,
}

/// Identifies why the executor is asking whether a unit's inputs are valid.
/// A checkpoint read can share one schedule-wide preflight witness, while a
/// newly produced checkpoint must be guarded by a fresh witness because the
/// repository may have changed while the worker was running.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AnalysisInputValidation {
    Reuse,
    CheckpointWrite,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AnalysisUnitProgress {
    pub unit_id: String,
    pub adapter: String,
    pub status: String,
    pub reused: bool,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub protocol_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// Loader observations the worker reported for this execution unit: the
    /// negotiated split identity, whether the loader scope was applied or
    /// widened, and the package loader's target, syntax, body, and memory
    /// counters, plus the peak resident memory the core's own memory watch
    /// sampled for the worker tree ([`WORKER_PEAK_MEMORY_KEY`]).  Canonical
    /// profiles strip these per-execution values, so the ledger is where a
    /// scan explains what each unit actually loaded and held.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub loader: BTreeMap<String, String>,
    /// Why the unit is incomplete and whether its checkpoint was reused or
    /// stored.  Worker facts come only from the unit's own executed or
    /// replayed stream; plan references are added by the scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<AnalysisUnitDiagnosis>,
}

/// Ledger key of the peak resident memory the core sampled for a unit's worker
/// process tree, in bytes.  It is the measure `scan.max_worker_memory_bytes`
/// is enforced against, so it is recorded for every executed unit, whether
/// the worker reported loader metrics or not and whether it completed or was
/// stopped at the budget.  Replayed checkpoints have no worker to sample.
pub const WORKER_PEAK_MEMORY_KEY: &str = "analysis_worker_peak_memory_bytes";

/// Worker profile properties copied into the execution ledger of one unit.
const LOADER_OBSERVATION_KEYS: [&str; 23] = [
    "analysis_split_plan_id",
    "analysis_execution_unit_id",
    "analysis_split_kind",
    "analysis_loader_kind",
    "analysis_loader_input_split",
    "analysis_loader_scope",
    "analysis_loader_mode",
    "analysis_scope",
    "go_call_graph_program_scope",
    "go_loader_target_packages",
    "go_loader_target_files",
    "go_loader_syntax_packages",
    "go_loader_syntax_equals_targets",
    "go_loader_loaded_packages",
    "go_loader_body_files",
    "go_loader_declaration_only_files",
    "go_loader_reference_packages_export",
    "go_loader_reference_packages_source",
    "go_loader_peak_rss_bytes",
    "go_loader_child_max_rss_bytes",
    "go_loader_build_cache",
    "go_loader_build_cache_reused",
    "go_reference_fingerprint",
];

/// The loader observations of a worker stream: the properties of its
/// source-batch profile declarations that describe what the worker loaded.
/// Several declarations of one execution unit (a typed prefix echoed on a
/// semantic stream) agree on these keys; the last declaration wins.
pub(crate) fn loader_observations(events: &[Value]) -> BTreeMap<String, String> {
    let mut observations = BTreeMap::new();
    for event in events {
        if event["event"] != "profile_declared" {
            continue;
        }
        let Some(properties) = event["profile"]["properties"].as_object() else {
            continue;
        };
        if properties
            .get("analysis_unit_contract")
            .and_then(Value::as_str)
            != Some("depgraph-analysis-unit-v2")
        {
            continue;
        }
        for key in LOADER_OBSERVATION_KEYS {
            if let Some(value) = properties.get(key).and_then(Value::as_str) {
                observations.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    observations
}

/// A package-bounded Go execution unit: the logical unit, stage, and package
/// roots its negotiated `split.loader` binds.  Units of workers that did not
/// negotiate loader scope, and module-bounded units, have no binding.
struct ReferenceBinding {
    unit_id: String,
    stage: String,
    package_roots: BTreeSet<String>,
}

/// A completed typed unit's reported in-repo import closure, used when a later
/// executor (a re-split of only the semantic stage) no longer has that typed
/// work item in its own list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TypedReferenceFingerprint {
    pub unit_id: String,
    pub package_roots: BTreeSet<String>,
    pub fingerprint: Option<String>,
}

fn reference_binding(item: &AnalysisWorkItem) -> Option<ReferenceBinding> {
    let request = item.request.as_ref()?;
    let loader = &request["split"]["loader"];
    if loader["kind"] != "package" {
        return None;
    }
    Some(ReferenceBinding {
        unit_id: request["unit_id"].as_str()?.to_owned(),
        stage: request["stage"].as_str()?.to_owned(),
        package_roots: loader["package_roots"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    })
}

/// Fold the `go_reference_fingerprint` every typed prerequisite of a
/// package-bounded semantic unit reported into the unit's checkpoint key.
///
/// The static key binds the module context the planner saw.  The fingerprint
/// the typed worker reports binds the in-repository import closure it actually
/// type-checked for the same package roots, which build constraints, test
/// variants, and `replace` directives can narrow or widen beyond what static
/// discovery resolves.  A semantic checkpoint is therefore reused only when
/// the typed stage of this scan loaded the same closure content.  Typed units
/// of the same executor are ingested before their semantic stage dispatches;
/// a re-split that keeps those typed units and only re-runs semantic work
/// supplies their fingerprints through `retained`.
///
/// The fingerprints occupy the key's own `reference_digest` slot: the static
/// `input_digest` still has to equal the request's context fingerprint for the
/// input validation that guards every checkpoint write and reuse.  An empty
/// or incomplete set is not a valid binding: the caller then skips checkpoint
/// read and write rather than persisting a digest of missing values.
fn bind_reference_fingerprints(
    index: usize,
    item: &mut AnalysisWorkItem,
    bindings: &[Option<ReferenceBinding>],
    progress: &AnalysisExecutionProgress,
    retained: &[TypedReferenceFingerprint],
) {
    let Some(binding) = bindings[index].as_ref() else {
        return;
    };
    if binding.stage != "semantic" {
        return;
    }
    let Some(key) = item.checkpoint_key.as_mut() else {
        return;
    };
    let mut fingerprints = BTreeSet::new();
    let mut matched = false;
    let mut missing = false;
    for (other, candidate) in bindings.iter().enumerate() {
        if other == index {
            continue;
        }
        let Some(candidate) = candidate.as_ref() else {
            continue;
        };
        if candidate.unit_id != binding.unit_id
            || candidate.stage != "typed"
            || candidate.package_roots.is_disjoint(&binding.package_roots)
        {
            continue;
        }
        matched = true;
        match progress.units.get(other).and_then(|unit| {
            unit.loader
                .get("go_reference_fingerprint")
                .filter(|value| !value.is_empty())
                .cloned()
        }) {
            Some(fingerprint) => {
                fingerprints.insert(fingerprint);
            }
            None => missing = true,
        }
    }
    for prior in retained {
        if prior.unit_id != binding.unit_id
            || prior.package_roots.is_disjoint(&binding.package_roots)
        {
            continue;
        }
        matched = true;
        match prior
            .fingerprint
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            Some(fingerprint) => {
                fingerprints.insert(fingerprint.to_owned());
            }
            None => missing = true,
        }
    }
    if !matched || missing || fingerprints.is_empty() {
        return;
    }
    let Ok(payload) = serde_json::to_vec(&json!({
        "contract":"analysis-go-reference-binding-v1",
        "reference_fingerprints":fingerprints,
    })) else {
        return;
    };
    key.reference_digest = Some(format!("{:x}", Sha256::digest(payload)));
}

/// Package-bounded semantic checkpoints are only read or written after the
/// typed reference closure has been bound into `reference_digest`.  Module
/// loader units and earlier stages keep the historical key.
fn package_semantic_checkpoint_bound(item: &AnalysisWorkItem) -> bool {
    match reference_binding(item) {
        Some(binding) if binding.stage == "semantic" => item
            .checkpoint_key
            .as_ref()
            .and_then(|key| key.reference_digest.as_deref())
            .is_some_and(|digest| !digest.is_empty()),
        _ => true,
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct AnalysisExecutionProgress {
    pub units: Vec<AnalysisUnitProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
}

/// Observation is scoped to one scan future, so concurrent scans cannot share
/// progress. It does not grant cancellation or Store mutation authority.
#[derive(Clone, Debug, Default)]
pub struct AnalysisProgressObserver(
    Arc<Mutex<AnalysisExecutionProgress>>,
    Arc<std::sync::atomic::AtomicU64>,
);

impl AnalysisProgressObserver {
    pub fn revision(&self) -> u64 {
        self.1.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn snapshot(&self) -> AnalysisExecutionProgress {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn counts(&self) -> (u64, u64) {
        let progress = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            progress
                .units
                .iter()
                .filter(|unit| matches!(unit.status.as_str(), "completed" | "failed" | "cancelled"))
                .count() as u64,
            progress.units.len() as u64,
        )
    }
}

tokio::task_local! { static ANALYSIS_PROGRESS: AnalysisProgressObserver; }
tokio::task_local! { static ANALYSIS_PROGRESS_PLACEMENT: AnalysisProgressPlacement; }

/// Where a nested executor's units sit in the observed progress of the scan.
#[derive(Clone, Copy)]
enum AnalysisProgressPlacement {
    /// The nested executor re-attempts the observed unit at this index.
    Slot(usize),
    /// The nested executor's units follow the first `offset` observed units.
    Append { offset: usize },
}

pub async fn observe_analysis_progress<F: std::future::Future>(
    observer: AnalysisProgressObserver,
    future: F,
) -> F::Output {
    ANALYSIS_PROGRESS.scope(observer, future).await
}

/// Runs a nested single-unit executor that re-attempts the unit at `index` of
/// the enclosing executor. Its progress then updates only that unit of the
/// observed progress instead of replacing every unit of the scan.
pub(crate) async fn observe_analysis_unit_slot<F: std::future::Future>(
    index: usize,
    future: F,
) -> F::Output {
    ANALYSIS_PROGRESS_PLACEMENT
        .scope(AnalysisProgressPlacement::Slot(index), future)
        .await
}

/// Publishes `base` and runs a nested executor whose units are appended after
/// it, so re-split replacements are observed in the order the scan result
/// lists them, after every unit already in `base`.
pub(crate) async fn observe_analysis_replacement_units<F: std::future::Future>(
    base: &AnalysisExecutionProgress,
    future: F,
) -> F::Output {
    publish_progress(base);
    let offset = base.units.len();
    ANALYSIS_PROGRESS_PLACEMENT
        .scope(AnalysisProgressPlacement::Append { offset }, future)
        .await
}

pub(crate) fn publish_progress(progress: &AnalysisExecutionProgress) {
    let _ = ANALYSIS_PROGRESS.try_with(|observer| {
        {
            let mut observed = observer
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match ANALYSIS_PROGRESS_PLACEMENT.try_with(|placement| *placement) {
                Ok(AnalysisProgressPlacement::Slot(slot)) => {
                    merge_unit_slot_progress(&mut observed, progress, 0, slot);
                }
                Ok(AnalysisProgressPlacement::Append { offset }) => {
                    observed.units.truncate(offset);
                    observed.units.extend_from_slice(&progress.units);
                    if progress.stop_reason.is_some() {
                        observed.stop_reason.clone_from(&progress.stop_reason);
                    }
                }
                Err(_) => *observed = progress.clone(),
            }
        }
        observer
            .1
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    });
}

pub(crate) fn publish_unit_progress(progress: &AnalysisExecutionProgress, index: usize) {
    let _ = ANALYSIS_PROGRESS.try_with(|observer| {
        {
            let mut observed = observer
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = match ANALYSIS_PROGRESS_PLACEMENT.try_with(|placement| *placement) {
                Ok(AnalysisProgressPlacement::Slot(slot)) => slot,
                Ok(AnalysisProgressPlacement::Append { offset }) => offset + index,
                Err(_) => index,
            };
            merge_unit_slot_progress(&mut observed, progress, index, slot);
        }
        observer
            .1
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    });
}

/// Copies one unit into the observed progress only where the observed unit
/// is the same unit, so a nested executor or a stale index cannot overwrite
/// another unit's progress.
fn merge_unit_slot_progress(
    observed: &mut AnalysisExecutionProgress,
    progress: &AnalysisExecutionProgress,
    index: usize,
    slot: usize,
) {
    let (Some(unit), Some(target)) = (progress.units.get(index), observed.units.get_mut(slot))
    else {
        return;
    };
    if target.unit_id == unit.unit_id {
        *target = unit.clone();
    }
    if progress.stop_reason.is_some() {
        observed.stop_reason.clone_from(&progress.stop_reason);
    }
}

/// The executor uses one monotonic clock for per-unit elapsed time and the
/// optional scan budget. The private seam lets scheduler tests advance time
/// without sleeping; production uses the process monotonic clock.
trait AnalysisClock: Send + Sync {
    fn now(&self) -> Instant;
}

struct MonotonicAnalysisClock;

impl AnalysisClock for MonotonicAnalysisClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// One optional scan-wide budget is shared by the real timer and the
/// scheduler's observation point. The timer remains responsible for waking a
/// scan during synchronous work; the scheduler check makes the same policy
/// deterministic for tests and catches a budget that expires between units.
struct AnalysisBudget {
    started: Option<Instant>,
    seconds: Option<u64>,
}

impl AnalysisBudget {
    fn start(seconds: Option<u64>, clock: &dyn AnalysisClock) -> Self {
        Self {
            started: seconds.map(|_| clock.now()),
            seconds,
        }
    }

    fn duration(&self) -> Option<Duration> {
        self.seconds.map(Duration::from_secs)
    }

    fn expired(&self, clock: &dyn AnalysisClock) -> bool {
        let (Some(started), Some(seconds)) = (self.started, self.seconds) else {
            return false;
        };
        clock.now().saturating_duration_since(started) >= Duration::from_secs(seconds)
    }
}

/// The time on `clock` from `started` to `finished`, which a unit's task noted
/// a while ago.
fn run_millis(clock: &dyn AnalysisClock, started: Instant, finished: Instant) -> u64 {
    let clock_time = |noted: Instant| {
        let now = clock.now();
        now.checked_sub(noted.elapsed()).unwrap_or(now)
    };
    let started = clock_time(started);
    let duration = clock_time(finished).saturating_duration_since(started);
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

/// A caller's optional total budget also runs while static discovery performs
/// synchronous IO. Dropping the guard wakes and joins its thread immediately.
pub(crate) struct ScanBudgetGuard {
    stop: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ScanBudgetGuard {
    pub(crate) fn start(seconds: Option<u64>, cancellation: &CancellationToken) -> Option<Self> {
        let clock = MonotonicAnalysisClock;
        let budget = AnalysisBudget::start(seconds, &clock);
        let duration = budget.duration()?;
        let cancellation = cancellation.clone();
        let (stop, receiver) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            if matches!(
                receiver.recv_timeout(duration),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) && budget.expired(&clock)
            {
                cancellation.cancel_for_budget();
            }
        });
        Some(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for ScanBudgetGuard {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(crate) struct AnalysisExecutionContext<'a> {
    pub root: &'a Path,
    pub scan_id: &'a str,
    pub config: &'a Config,
    pub cache_mode: ScanCacheMode,
    pub cancellation: &'a CancellationToken,
    /// Worker artifact and toolchain identities memoized for this scan.
    pub tool_fingerprints: &'a ToolFingerprintMemo,
}

pub(crate) async fn execute_analysis_units<F, V>(
    store: &mut Store,
    context: &AnalysisExecutionContext<'_>,
    work: Vec<AnalysisWorkItem>,
    consume: F,
    validate_inputs: V,
) -> Result<AnalysisExecutionProgress>
where
    F: FnMut(&mut Store, &str, WorkerOutput) -> Result<bool>,
    V: Fn(&AnalysisWorkItem, AnalysisInputValidation) -> bool + Send + Sync,
{
    execute_analysis_units_with_retained_typed(store, context, work, consume, validate_inputs, &[])
        .await
}

/// Same as [`execute_analysis_units`], but a checkpoint in `known` that still
/// holds the same bytes is not read. `consume` also gets what a later scan has
/// to know of the checkpoint of each result. The caller prunes the checkpoints
/// once it has read those that it needs.
///
/// `results_ahead` gets the events of a large result while they arrive, if
/// `consume` gets that result next.
pub(crate) async fn execute_analysis_units_with_known<F, V>(
    store: &mut Store,
    context: &AnalysisExecutionContext<'_>,
    work: Vec<AnalysisWorkItem>,
    consume: F,
    validate_inputs: V,
    known: Option<&KnownCheckpoints>,
    results_ahead: Option<&ResultsAhead>,
) -> Result<AnalysisExecutionProgress>
where
    F: FnMut(&mut Store, &str, UnitOutput, Option<Arc<KnownCheckpoint>>) -> Result<bool>,
    V: Fn(&AnalysisWorkItem, AnalysisInputValidation) -> bool + Send + Sync,
{
    let options = ExecutionOptions {
        verify_checkpoints: must_verify_checkpoints(),
        known,
        results_ahead,
        ..ExecutionOptions::default()
    };
    let clock = MonotonicAnalysisClock;
    run_schedule(
        store,
        context,
        work,
        &clock,
        consume,
        validate_inputs,
        options,
    )
    .await
}

/// Whether a checkpoint hit still runs, to compare both.
fn must_verify_checkpoints() -> bool {
    let is_requested = std::env::var("DEPGRAPH_VERIFY_CHECKPOINTS").as_deref() == Ok("1");
    #[cfg(test)]
    let is_requested = TEST_VERIFY_CHECKPOINTS
        .try_with(|&v| v)
        .unwrap_or(is_requested);
    is_requested
}

#[cfg(test)]
tokio::task_local! {
    // 並列テストのプロセス環境を変更せず、実スキャンで検証経路を通す。
    pub(crate) static TEST_VERIFY_CHECKPOINTS: bool;
}

/// Same as [`execute_analysis_units`], with typed reference fingerprints from
/// units that completed in an earlier executor of this scan (re-split
/// replacements that no longer include those typed work items).
pub(crate) async fn execute_analysis_units_with_retained_typed<F, V>(
    store: &mut Store,
    context: &AnalysisExecutionContext<'_>,
    work: Vec<AnalysisWorkItem>,
    consume: F,
    validate_inputs: V,
    retained_typed: &[TypedReferenceFingerprint],
) -> Result<AnalysisExecutionProgress>
where
    F: FnMut(&mut Store, &str, WorkerOutput) -> Result<bool>,
    V: Fn(&AnalysisWorkItem, AnalysisInputValidation) -> bool + Send + Sync,
{
    let clock = MonotonicAnalysisClock;
    execute_analysis_units_with_clock(
        store,
        context,
        work,
        &clock,
        consume,
        validate_inputs,
        ExecutionOptions {
            retained_typed,
            verify_checkpoints: must_verify_checkpoints(),
            ..ExecutionOptions::default()
        },
    )
    .await
}

/// A unit whose task has not been joined yet.
struct RunningUnit {
    index: usize,
    unit_id: String,
    adapter: AdapterKind,
    /// The stage that its worker may run more units of.
    kept_worker_stage: Option<String>,
    /// When its worker started, once the task has told the executor.
    started: Option<Instant>,
}

impl RunningUnit {
    fn waiting(index: usize, item: &AnalysisWorkItem) -> Self {
        Self {
            index,
            unit_id: item.unit_id.clone(),
            adapter: item.spec.adapter,
            kept_worker_stage: kept_worker_stage(item).map(ToOwned::to_owned),
            started: None,
        }
    }
}

/// What the task of a unit did.
enum UnitTaskResult {
    Run {
        output: WorkerOutput,
        started: Instant,
        finished: Instant,
    },
    Replay(UnitReplay),
    /// The unit has to run: its checkpoint cannot be used, or only shows what
    /// the output of the run has to be.
    NotReplayed {
        expected_digest: Option<String>,
    },
}

/// A stored result that takes the place of a run.
struct UnitReplay {
    /// Without the events unless they had to be read.
    output: Option<WorkerOutput>,
    known: Arc<KnownCheckpoint>,
}

/// Reads the checkpoint of `item` and checks it like the output of a worker.
/// The files that a Rust unit includes may have changed nevertheless.
pub(crate) fn read_checkpoint(
    item: &AnalysisWorkItem,
    checkpoints: &UnitCheckpointStore,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
) -> Option<(WorkerOutput, KnownCheckpoint)> {
    let (raw, payload_digest) = checkpoints
        .read_raw_with_digest(item.checkpoint_key.as_ref()?)
        .ok()
        .flatten()?;
    let output = replay_analysis_checkpoint_raw(raw, &item.spec, root, scan_id, config).ok()?;
    validate_unit_output(item, &output, true).ok()?;
    let (reusability, diagnosis) = assess_output(item.request.as_ref(), &output);
    if !reusability.reusable() {
        return None;
    }
    let events = StoredEvents {
        key: item.checkpoint_key.clone()?,
        payload_digest,
        count: output.events.len() as u64,
    };
    let known = known_checkpoint(&output, events, &reusability, &diagnosis);
    Some((output, known))
}

/// What a later scan has to know of the output if its checkpoint is unchanged.
fn known_checkpoint(
    output: &WorkerOutput,
    events: StoredEvents,
    reusability: &CheckpointReusability,
    diagnosis: &AnalysisUnitDiagnosis,
) -> KnownCheckpoint {
    KnownCheckpoint {
        events,
        loader: loader_observations(&output.events.named("profile_declared").collect::<Vec<_>>()),
        worker_facts: diagnosis.worker.clone(),
        examples: diagnosis.examples.clone(),
        is_partial: *reusability == CheckpointReusability::Partial,
        include_targets: if output.adapter == AdapterKind::Rust {
            include_targets(&output.events)
        } else {
            Vec::new()
        },
    }
}

#[derive(Default)]
struct ExecutionOptions<'a> {
    retained_typed: &'a [TypedReferenceFingerprint],
    verify_checkpoints: bool,
    known: Option<&'a KnownCheckpoints>,
    results_ahead: Option<&'a ResultsAhead>,
}

async fn execute_analysis_units_with_clock<F, V>(
    store: &mut Store,
    context: &AnalysisExecutionContext<'_>,
    work: Vec<AnalysisWorkItem>,
    clock: &dyn AnalysisClock,
    mut consume: F,
    validate_inputs: V,
    options: ExecutionOptions<'_>,
) -> Result<AnalysisExecutionProgress>
where
    F: FnMut(&mut Store, &str, WorkerOutput) -> Result<bool>,
    V: Fn(&AnalysisWorkItem, AnalysisInputValidation) -> bool + Send + Sync,
{
    let consume = |store: &mut Store, unit_id: &str, output: UnitOutput, _| {
        consume(store, unit_id, output.read(context))
    };
    run_schedule(
        store,
        context,
        work,
        clock,
        consume,
        validate_inputs,
        options,
    )
    .await
}

async fn run_schedule<F, V>(
    store: &mut Store,
    context: &AnalysisExecutionContext<'_>,
    work: Vec<AnalysisWorkItem>,
    clock: &dyn AnalysisClock,
    mut consume: F,
    validate_inputs: V,
    options: ExecutionOptions<'_>,
) -> Result<AnalysisExecutionProgress>
where
    F: FnMut(&mut Store, &str, UnitOutput, Option<Arc<KnownCheckpoint>>) -> Result<bool>,
    V: Fn(&AnalysisWorkItem, AnalysisInputValidation) -> bool + Send + Sync,
{
    let AnalysisExecutionContext {
        root,
        config,
        cache_mode,
        cancellation,
        ..
    } = *context;
    let checkpoints = if cache_mode == ScanCacheMode::Enabled {
        store.database_path().and_then(|path| {
            match UnitCheckpointStore::open(&path, config.scan.max_protocol_bytes) {
                Ok(checkpoints) => Some(Arc::new(checkpoints)),
                Err(error) => {
                    tracing::warn!(%error, "analysis checkpoints unavailable; continuing without reuse");
                    None
                }
            }
        })
    } else {
        None
    };
    let budget = AnalysisBudget::start(config.scan.total_budget_seconds, clock);
    let prerequisites = stage_prerequisites(&work)?;
    let reference_bindings = work.iter().map(reference_binding).collect::<Vec<_>>();
    // One build cache serves every package-scoped Go unit of this scan, and one
    // directory the Web units, which prepare the same context files. Both are
    // removed with the scan; other units never see them.
    let scan_caches = work
        .iter()
        .zip(&reference_bindings)
        .filter_map(|(item, binding)| scan_cache_env(item, binding.as_ref()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|env| {
            let store_path = store.database_path();
            let cache = if env == WEB_SCAN_CACHE_ENV {
                ScanBuildCache::open_web(store_path.as_deref(), root)
            } else {
                ScanBuildCache::open(store_path.as_deref(), root)
            };
            Some((env, cache?))
        })
        .collect::<BTreeMap<_, _>>();
    let progress = AnalysisExecutionProgress {
        units: work
            .iter()
            .map(|item| AnalysisUnitProgress {
                unit_id: item.unit_id.clone(),
                adapter: item.spec.adapter.name().into(),
                status: "queued".into(),
                reused: false,
                stage: item
                    .request
                    .as_ref()
                    .and_then(|request| request["stage"].as_str())
                    .unwrap_or("repository")
                    .to_owned(),
                duration_ms: 0,
                protocol_events: 0,
                failure_reason: None,
                loader: BTreeMap::new(),
                diagnosis: None,
            })
            .collect(),
        stop_reason: None,
    };
    publish_progress(&progress);
    let (start_notices, noticed_starts) = mpsc::unbounded_channel();
    let (large_streams, noticed_streams) = mpsc::unbounded_channel();
    let results_ahead = options.results_ahead;
    let mut schedule = UnitSchedule {
        context,
        options,
        clock,
        validate_inputs,
        checkpoints,
        reference_bindings,
        prerequisites,
        scan_caches,
        kept_workers: KeptWorkers::new(&config.scan),
        progress,
        shared_inventory: None,
        go_inventory: None,
        pending: work.into_iter().enumerate().collect(),
        not_replayed: BTreeMap::new(),
        slots: UnitSlots::new(config.scan.max_concurrent_units),
        start_notices,
        noticed_starts,
        large_streams,
        noticed_streams,
        arriving: BTreeMap::new(),
        ahead: None,
        running: JoinSet::new(),
        running_units: BTreeMap::new(),
        ready: BTreeMap::new(),
        ingested: 0,
        read_witness: ReadWitnessState::default(),
        key_records: BTreeMap::new(),
        replayed_digests: BTreeMap::new(),
        checkpoint_pruning: None,
    };
    loop {
        if cancellation.is_cancelled() {
            schedule.cancel_waiting_units();
        }
        while schedule.ahead.is_none()
            && let Some(result) = schedule.ready.remove(&schedule.ingested)
        {
            let index = schedule.ingested;
            schedule.slots.pass(index);
            if let Some(UnitResult {
                unit_id,
                output,
                reused,
                staged,
                known,
            }) = result
            {
                schedule.note_output(index, reused, &output, known.as_deref());
                let slots = schedule.slots.clone();
                let (complete, advanced) = schedule.work_beside(|| {
                    let complete = consume(store, &unit_id, output, known);
                    slots.store_is_free();
                    complete
                });
                schedule.finish_ingestion(index, &unit_id, reused, staged, complete?);
                advanced?;
            } else {
                schedule.slots.store_is_free();
                schedule.progress.units[index].status = "cancelled".into();
                publish_unit_progress(&schedule.progress, index);
            }
            schedule.ingested += 1;
            // The caller notices a cancellation only while this future waits.
            tokio::task::yield_now().await;
        }
        if budget.expired(clock) {
            cancellation.cancel_for_budget();
        }
        schedule.prepare_units()?;
        if schedule.ahead.is_none() && schedule.ready.contains_key(&schedule.ingested) {
            continue;
        }
        schedule.start_ahead();
        match schedule.next_news().await {
            Some(UnitNews::Finished(result)) => schedule.finish_task(*result)?,
            Some(UnitNews::Ahead(finished)) => {
                let (more_come, advanced) = schedule.work_beside(|| {
                    !cancellation.is_cancelled()
                        && results_ahead.is_some_and(|results_ahead| {
                            results_ahead.ingest(store, context.scan_id, &finished)
                        })
                });
                advanced?;
                schedule.go_on_ahead(more_come.then_some(finished));
                // The caller notices a cancellation only while this future waits.
                tokio::task::yield_now().await;
            }
            None if cancellation.is_cancelled() && schedule.has_waiting_units() => {}
            None => break,
        }
    }
    let mut progress = schedule.progress;
    if cancellation.is_cancelled() {
        progress.stop_reason = Some(
            if cancellation.is_budget_exhausted() {
                "total-budget-exceeded"
            } else {
                "cancelled"
            }
            .into(),
        );
    }
    publish_progress(&progress);
    Ok(progress)
}

/// What the Store takes of a unit.
struct UnitResult {
    unit_id: String,
    output: UnitOutput,
    reused: bool,
    staged: Option<StagedUnitCheckpoint>,
    /// What its checkpoint holds, unless it has none.
    known: Option<Arc<KnownCheckpoint>>,
}

/// `None` for a unit that never started because the scan was cancelled first.
type UnitTask = Option<(AnalysisWorkItem, UnitTaskResult)>;
type UnitTaskJoin = std::result::Result<(tokio::task::Id, UnitTask), JoinError>;

/// The task-local values that the steps of a schedule read.
struct ScheduleTaskLocals {
    progress: Option<AnalysisProgressObserver>,
    placement: Option<AnalysisProgressPlacement>,
    inventory_filter: Option<InventoryFilter>,
}

impl ScheduleTaskLocals {
    fn current() -> Self {
        Self {
            progress: ANALYSIS_PROGRESS.try_with(Clone::clone).ok(),
            placement: ANALYSIS_PROGRESS_PLACEMENT.try_with(Clone::clone).ok(),
            inventory_filter: SCAN_FILTER.try_with(Clone::clone).ok(),
        }
    }

    /// Runs `run` on another thread as if it ran in the task.
    fn scope<T>(self, run: impl FnOnce() -> T) -> T {
        fn with<V: 'static, T>(
            key: &'static LocalKey<V>,
            value: Option<V>,
            run: impl FnOnce() -> T,
        ) -> T {
            match value {
                Some(value) => key.sync_scope(value, run),
                None => run(),
            }
        }
        with(&ANALYSIS_PROGRESS, self.progress, || {
            with(&ANALYSIS_PROGRESS_PLACEMENT, self.placement, || {
                with(&SCAN_FILTER, self.inventory_filter, run)
            })
        })
    }
}

/// What the schedule waits for.
enum UnitNews {
    Finished(Box<UnitTaskJoin>),
    /// Some events of the next result may wait for the Store.
    Ahead(FinishedEvents),
}

/// The units of one executor: which wait, which run, and what waits for the
/// Store. Its steps never touch the Store, so they go on while the Store takes
/// a result, see [`UnitSchedule::work_beside`].
struct UnitSchedule<'a, V> {
    // Dropped first: a task may still use the caches of the scan.
    running: JoinSet<UnitTask>,
    running_units: BTreeMap<tokio::task::Id, RunningUnit>,
    context: &'a AnalysisExecutionContext<'a>,
    options: ExecutionOptions<'a>,
    clock: &'a dyn AnalysisClock,
    validate_inputs: V,
    checkpoints: Option<Arc<UnitCheckpointStore>>,
    reference_bindings: Vec<Option<ReferenceBinding>>,
    prerequisites: Vec<Option<usize>>,
    scan_caches: BTreeMap<&'static str, ScanBuildCache>,
    kept_workers: KeptWorkers,
    progress: AnalysisExecutionProgress,
    shared_inventory: Option<Arc<Vec<u8>>>,
    go_inventory: Option<Arc<Vec<u8>>>,
    pending: VecDeque<(usize, AnalysisWorkItem)>,
    /// Units whose checkpoint turned out to be unusable. They are prepared and
    /// run their worker.
    not_replayed: BTreeMap<usize, AnalysisWorkItem>,
    slots: UnitSlots,
    start_notices: mpsc::UnboundedSender<(tokio::task::Id, Instant)>,
    noticed_starts: mpsc::UnboundedReceiver<(tokio::task::Id, Instant)>,
    large_streams: mpsc::UnboundedSender<(usize, ArrivingEvents)>,
    noticed_streams: mpsc::UnboundedReceiver<(usize, ArrivingEvents)>,
    /// The large streams of running units that wait for their turn at the Store.
    arriving: BTreeMap<usize, ArrivingEvents>,
    /// What the Store takes ahead of the result of the next unit.
    ahead: Option<FinishedEvents>,
    /// What the Store takes at each index: `None` for a unit that never started
    /// because the scan was cancelled first.
    ready: BTreeMap<usize, Option<UnitResult>>,
    /// How many units are finished: the Store has taken their result, and its
    /// answer is noted.
    ingested: usize,
    read_witness: ReadWitnessState,
    key_records: BTreeMap<usize, UnitKeyRecord>,
    /// With DEPGRAPH_VERIFY_CHECKPOINTS=1 a checkpoint hit still runs: the
    /// fresh output is used and compared with the replayed one.
    replayed_digests: BTreeMap<usize, (UnitCheckpointKey, String)>,
    /// Present once a checkpoint was written, unless the scan prunes them itself.
    checkpoint_pruning: Option<PruneGuard>,
}

impl<V> UnitSchedule<'_, V>
where
    V: Fn(&AnalysisWorkItem, AnalysisInputValidation) -> bool + Send + Sync,
{
    /// The results that wait still enter the Store: they belong to the partial
    /// attempt, and their failures are reported.
    fn cancel_waiting_units(&mut self) {
        let waiting = self.pending.drain(..).map(|(index, _)| index);
        let not_replayed = std::mem::take(&mut self.not_replayed).into_keys();
        self.ready
            .extend(waiting.chain(not_replayed).map(|index| (index, None)));
        self.end_idle_workers();
    }

    fn has_waiting_units(&self) -> bool {
        !self.pending.is_empty() || !self.not_replayed.is_empty()
    }

    fn note_start(&mut self, (task_id, started): (tokio::task::Id, Instant)) {
        // The notice of a unit that finished right away may come late.
        let Some(unit) = self.running_units.get_mut(&task_id) else {
            return;
        };
        unit.started = Some(started);
        self.progress.units[unit.index].status = "running".into();
        publish_unit_progress(&self.progress, unit.index);
        tracing::info!(unit_id = unit.unit_id, "analysis unit started");
        // The unit does not wait any more, so nobody may need a kept worker.
        self.end_idle_workers();
    }

    fn note_output(
        &mut self,
        index: usize,
        reused: bool,
        output: &UnitOutput,
        known: Option<&KnownCheckpoint>,
    ) {
        let unit = &mut self.progress.units[index];
        if let Some(known) = known {
            unit.protocol_events = known.events.count;
            unit.loader.clone_from(&known.loader);
        }
        // Only a unit that ran can have answered queries.
        let UnitOutput::Read(output, _) = output else {
            return;
        };
        self.read_witness.record_answers(index, reused, output);
        if known.is_none() {
            let profiles = output.events.named("profile_declared").collect::<Vec<_>>();
            unit.protocol_events = output.events.len() as u64;
            unit.loader = loader_observations(&profiles);
        }
        if let Some(bytes) = output.peak_memory_bytes {
            unit.loader
                .insert(WORKER_PEAK_MEMORY_KEY.to_owned(), bytes.to_string());
        }
        unit.failure_reason = output.failure_kind.map(|kind| kind.as_str().to_owned());
    }

    /// Records what the Store made of a result, and publishes its checkpoint.
    fn finish_ingestion(
        &mut self,
        index: usize,
        unit_id: &str,
        reused: bool,
        staged: Option<StagedUnitCheckpoint>,
        complete: bool,
    ) {
        let Self {
            context: AnalysisExecutionContext { cancellation, .. },
            options,
            checkpoints,
            progress,
            read_witness,
            key_records,
            checkpoint_pruning,
            ..
        } = self;
        // A replayed or staged stream the Store rejects is neither reused
        // nor stored.
        let not_stored = if !complete {
            (reused || staged.is_some()).then_some("ingestion-failed")
        } else if let (Some(checkpoints), Some(staged)) = (&checkpoints, staged) {
            if cancellation.is_cancelled() {
                Some("cancelled")
            } else if let Err(error) = checkpoints.commit_without_prune(staged) {
                tracing::warn!(unit_id, %error, "analysis unit checkpoint could not be committed");
                Some("commit-failed")
            } else {
                if options.known.is_none() {
                    checkpoint_pruning.get_or_insert_with(|| PruneGuard(Arc::clone(checkpoints)));
                }
                read_witness.publish_index(index, checkpoints);
                None
            }
        } else {
            None
        };
        // The record follows the key this scan used, stored or replayed.
        if let (true, None, Some(checkpoints), Some(record)) = (
            complete,
            not_stored,
            &checkpoints,
            key_records.remove(&index),
        ) && checkpoints.read_unit_key_record(&record.unit).as_ref() != Some(&record)
            && let Err(error) = checkpoints.write_unit_key_record(&record)
        {
            tracing::warn!(unit_id, %error, "analysis unit key record could not be written");
        }
        let unit = &mut progress.units[index];
        if let (Some(reason), Some(diagnosis)) = (not_stored, unit.diagnosis.as_mut()) {
            diagnosis.checkpoint = format!("not-stored:{reason}");
        }
        if !complete && unit.failure_reason.is_none() {
            unit.failure_reason = Some("ingestion-failed".to_owned());
        }
        unit.status = if cancellation.is_cancelled() {
            "cancelled"
        } else if complete {
            "completed"
        } else {
            "failed"
        }
        .into();
        unit.reused = reused && complete;
        publish_unit_progress(progress, index);
        tracing::info!(unit_id, complete, reused, "analysis unit finished");
    }

    /// Prepares and starts the units that may go ahead. The slots make Store
    /// ingestion independent of worker timing without retaining the outputs of
    /// the whole repository in memory.
    fn prepare_units(&mut self) -> Result<()> {
        while !self.context.cancellation.is_cancelled() {
            if let Some((index, item)) = self.not_replayed.pop_first() {
                self.start_worker(index, item)?;
            } else if let Some((index, item, checkpoints)) = self.next_unit() {
                match checkpoints {
                    Some(checkpoints) => self.start_replay(index, item, checkpoints),
                    None => self.start_worker(index, item)?,
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    /// The first waiting unit that may go ahead, bound to what its key needs of
    /// the units before it, and the checkpoints that hold its result if they do.
    fn next_unit(&mut self) -> Option<(usize, AnalysisWorkItem, Option<Arc<UnitCheckpointStore>>)> {
        let next_ingest = self.slots.next_ingest();
        let position = self.pending.iter().position(|(index, item)| {
            self.prerequisites[*index].is_none_or(|previous| {
                previous < self.ingested
                    || (!starts_after_ingestion(item)
                        && (previous < next_ingest || self.ready.contains_key(&previous)))
            })
        })?;
        if !self.slots.may_admit(self.pending[position].0) {
            return None;
        }
        let (index, mut item) = self.pending.remove(position)?;
        let checkpoints = self.checkpoints.as_deref();
        let answers_lockfile_queries = self.read_witness.prepare_syntax(
            index,
            &mut item,
            &self.pending,
            &self.prerequisites,
            checkpoints,
        );
        self.read_witness
            .bind_semantic(index, &mut item, self.prerequisites[index], checkpoints);
        // After the lockfile binding: a probe list is chosen by whether the
        // checkpoint of the complete key exists.
        bind_declarations(&mut item, checkpoints, self.context.root);
        bind_reference_fingerprints(
            index,
            &mut item,
            &self.reference_bindings,
            &self.progress,
            self.options.retained_typed,
        );
        let has_checkpoint = |checkpoints: &&Arc<UnitCheckpointStore>| {
            !answers_lockfile_queries
                && lockfile_bound(&item)
                && package_semantic_checkpoint_bound(&item)
                && (item.checkpoint_key.as_ref()).is_some_and(|key| checkpoints.contains(key))
                && (self.validate_inputs)(&item, AnalysisInputValidation::Reuse)
        };
        let checkpoints = self.checkpoints.as_ref().filter(has_checkpoint).cloned();
        Some((index, item, checkpoints))
    }

    fn start_replay(
        &mut self,
        index: usize,
        item: AnalysisWorkItem,
        checkpoints: Arc<UnitCheckpointStore>,
    ) {
        let task_unit = RunningUnit::waiting(index, &item);
        let slot = self.slots.admit_replay(index);
        let root = self.context.root.to_path_buf();
        let scan_id = self.context.scan_id.to_owned();
        let scan_config = self.context.config.scan.clone();
        let cancellation = self.context.cancellation.clone();
        let verify_checkpoints = self.options.verify_checkpoints;
        let known = (self.options.known.filter(|_| !verify_checkpoints))
            .and_then(|known| known.of(&item.unit_id));
        let task = self.running.spawn(async move {
            if !slot.start(&cancellation).await {
                return None;
            }
            let replay = tokio::task::spawn_blocking(move || {
                let replay = known
                    .filter(|known| known.is_unchanged(&item, &checkpoints, &root))
                    .map(|known| UnitReplay {
                        output: None,
                        known,
                    })
                    .or_else(|| {
                        read_checkpoint(&item, &checkpoints, &root, &scan_id, &scan_config)
                            .filter(|(_, known)| {
                                includes_are_unchanged(&root, &known.include_targets)
                            })
                            .map(|(output, known)| UnitReplay {
                                output: Some(output),
                                known: Arc::new(known),
                            })
                    });
                (item, replay)
            });
            let (item, replay) = match replay.await {
                Ok(replay) => replay,
                Err(error) => resume_unwind(error.into_panic()),
            };
            let result = match replay {
                Some(replay) if !verify_checkpoints => {
                    slot.finish(replay.output.as_ref().map_or(0, WorkerOutput::memory_bytes));
                    UnitTaskResult::Replay(replay)
                }
                replay => UnitTaskResult::NotReplayed {
                    expected_digest: replay
                        .and_then(|replay| replay.output)
                        .map(|output| verification_digest(&output.events)),
                },
            };
            Some((item, result))
        });
        self.running_units.insert(task.id(), task_unit);
    }

    fn start_worker(&mut self, index: usize, item: AnalysisWorkItem) -> Result<()> {
        let AnalysisExecutionContext {
            root,
            scan_id,
            config,
            cancellation,
            ..
        } = *self.context;
        let (inventory, go_excludes) =
            if item.spec.adapter == AdapterKind::Go && !config.scan.exclude.is_empty() {
                (&mut self.go_inventory, config.scan.exclude.as_slice())
            } else {
                (&mut self.shared_inventory, &[][..])
            };
        let inventory_bytes = match inventory.as_ref() {
            Some(bytes) => Arc::clone(bytes),
            None => {
                let bytes = Arc::new(crate::repository_inventory::serialize_repository_inventory(
                    root,
                    go_excludes,
                )?);
                *inventory = Some(Arc::clone(&bytes));
                bytes
            }
        };
        let root = root.to_path_buf();
        let scan_id = scan_id.to_owned();
        let scan_config = config.scan.clone();
        let profiles = config.profiles.clone();
        let cancellation = cancellation.clone();
        let runtime_versions = self.context.tool_fingerprints.runtime_version_cache();
        let scan_cache = scan_cache_env(&item, self.reference_bindings[index].as_ref())
            .and_then(|env| Some((env, self.scan_caches.get(env)?.path().to_path_buf())));
        let task_unit = RunningUnit::waiting(index, &item);
        let slot = self.slots.admit(index);
        let kept_workers = self.kept_workers.clone();
        let stage = kept_worker_stage(&item).map(ToOwned::to_owned);
        let more_units = (stage.as_deref()).is_some_and(|stage| self.more_units_than(stage, 0));
        let start_notices = self.start_notices.clone();
        let large_streams = (self.options.results_ahead).map(|_| LargeStreams {
            index,
            announce: self.large_streams.clone(),
        });
        let task = self.running.spawn(async move {
            if !slot.start(&cancellation).await {
                return None;
            }
            let started = Instant::now();
            // Before the notice: a worker that no waiting unit needs is ended.
            let kept_worker = kept_workers.take(&item.spec, stage.as_deref(), slot.free_slots());
            let _ = start_notices.send((tokio::task::id(), started));
            let inventory_file = (|| -> Result<_> {
                let mut file = tempfile::Builder::new()
                    .prefix("depgraph-unit-inventory-")
                    .tempfile()?;
                file.write_all(&inventory_bytes)?;
                file.flush()?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.as_file()
                        .set_permissions(std::fs::Permissions::from_mode(0o400))?;
                }
                Ok(file)
            })();
            let request_file = item
                .request
                .as_ref()
                .map(|request| -> Result<_> {
                    let mut file = tempfile::Builder::new()
                        .prefix("depgraph-analysis-unit-")
                        .tempfile()?;
                    let parent = file
                        .path()
                        .parent()
                        .context("analysis request has no parent")?
                        .canonicalize()?;
                    if parent.starts_with(&root) {
                        anyhow::bail!(
                            "security policy violation: analysis request is inside scan root"
                        );
                    }
                    {
                        let mut writer = BufWriter::new(file.as_file_mut());
                        serde_json::to_writer(&mut writer, request)?;
                        writer.flush()?;
                    }
                    Ok(file)
                })
                .transpose();
            let files = inventory_file
                .and_then(|inventory| request_file.map(|request| (inventory, request)));
            let (output, worker) = match files {
                Ok((inventory_file, request_file)) => {
                    let inventory = inventory_file.path().to_path_buf();
                    let unit_request = request_file.as_ref().map(|file| file.path().to_path_buf());
                    let check = |output: &WorkerOutput| {
                        anyhow::ensure!(
                            inventory_unchanged(inventory_file.path(), &inventory_bytes),
                            "worker changed its repository inventory"
                        );
                        validate_unit_output(&item, output, false)
                    };
                    let (output, worker) = execute_worker_unit(
                        &item.spec,
                        WorkerUnitInput {
                            root,
                            scan_id,
                            config: scan_config,
                            profiles,
                            cancellation,
                            inventory,
                            unit_request,
                            more_units,
                            scan_cache,
                            runtime_versions: Some(runtime_versions),
                            large_streams,
                        },
                        kept_worker,
                        check,
                    )
                    .await;
                    drop(request_file);
                    (output, worker)
                }
                Err(error) => {
                    let error = error.to_string();
                    let output = WorkerOutput {
                        security_violation: crate::worker::is_security_error(&error),
                        error: Some(error),
                        failure_kind: Some(crate::worker::WorkerFailureKind::Other),
                        ..WorkerOutput::empty(item.spec.adapter)
                    };
                    (output, None)
                }
            };
            if let Some(worker) = worker.filter(|_| output.error.is_none())
                && let Some(stage) = &stage
            {
                kept_workers.keep(stage, worker);
            }
            slot.finish(output.memory_bytes());
            Some((
                item,
                UnitTaskResult::Run {
                    output,
                    started,
                    finished: Instant::now(),
                },
            ))
        });
        self.running_units.insert(task.id(), task_unit);
        Ok(())
    }

    /// Takes note of what a task did, and keeps what the Store takes of it.
    fn finish_task(&mut self, result: UnitTaskJoin) -> Result<()> {
        let (task_id, result) = match result {
            Ok((task_id, done)) => (task_id, Ok(done)),
            Err(error) => (error.id(), Err(error)),
        };
        let RunningUnit {
            index,
            unit_id,
            adapter,
            started,
            ..
        } = self
            .running_units
            .remove(&task_id)
            .context("analysis task has no owning unit")?;
        // The whole result is there now, so nothing is gained by starting on it.
        self.arriving.remove(&index);
        let result = match result {
            Ok(None) => None,
            Ok(Some((item, UnitTaskResult::NotReplayed { expected_digest }))) => {
                if let (Some(expected), Some(key)) = (expected_digest, &item.checkpoint_key) {
                    self.replayed_digests.insert(index, (key.clone(), expected));
                }
                self.not_replayed.insert(index, item);
                return Ok(());
            }
            Ok(Some((item, UnitTaskResult::Replay(replay)))) => {
                Some(self.finish_replay(index, item, replay)?)
            }
            Ok(Some((
                item,
                UnitTaskResult::Run {
                    output,
                    started,
                    finished,
                },
            ))) => {
                // The notice of its start may not have come yet.
                self.progress.units[index].status = "running".into();
                self.note_duration(index, started, finished);
                publish_unit_progress(&self.progress, index);
                Some(self.finish_run(index, item, output)?)
            }
            Err(error) => {
                if let Some(started) = started {
                    self.note_duration(index, started, Instant::now());
                }
                self.progress.units[index].diagnosis = Some(AnalysisUnitDiagnosis {
                    checkpoint: "not-stored:worker-failed".into(),
                    ..AnalysisUnitDiagnosis::default()
                });
                Some(UnitResult {
                    unit_id,
                    output: UnitOutput::Read(failed_task_output(adapter, &error), None),
                    reused: false,
                    staged: None,
                    known: None,
                })
            }
        };
        self.ready.insert(index, result);
        self.end_idle_workers();
        Ok(())
    }

    /// Whether more than `count` units that did not start can run in a kept
    /// worker of `stage`.
    fn more_units_than(&self, stage: &str, count: usize) -> bool {
        let items = (self.pending.iter().map(|(_, item)| item))
            .chain(self.not_replayed.values())
            .map(kept_worker_stage);
        let admitted = (self.running_units.values())
            .filter(|unit| unit.started.is_none())
            .map(|unit| unit.kept_worker_stage.as_deref());
        (items.chain(admitted))
            .filter(|unit_stage| *unit_stage == Some(stage))
            .nth(count)
            .is_some()
    }

    /// Ends the kept workers that no waiting unit needs, so they do not hold
    /// memory until the scan ends.
    fn end_idle_workers(&self) {
        self.kept_workers
            .end_idle(|stage, count| self.more_units_than(stage, count));
    }

    fn note_duration(&mut self, index: usize, started: Instant, finished: Instant) {
        self.progress.units[index].duration_ms = run_millis(self.clock, started, finished);
    }

    fn finish_replay(
        &mut self,
        index: usize,
        item: AnalysisWorkItem,
        replay: UnitReplay,
    ) -> Result<UnitResult> {
        let UnitReplay { output, known } = replay;
        let reusability = if known.is_partial {
            CheckpointReusability::Partial
        } else {
            CheckpointReusability::Complete
        };
        self.progress.units[index].diagnosis = Some(AnalysisUnitDiagnosis {
            checkpoint: checkpoint_disposition(true, &reusability),
            worker: known.worker_facts.clone(),
            examples: known.examples.clone(),
            ..AnalysisUnitDiagnosis::default()
        });
        refresh_index(&item, self.checkpoints.as_deref());
        if let Some(record) = key_record(&item) {
            self.key_records.insert(index, record);
        }
        let unit_id = item.unit_id.clone();
        let output = match output {
            Some(output) => UnitOutput::Read(output, None),
            None => UnitOutput::Unread(Box::new(UnreadResult {
                item,
                known: Arc::clone(&known),
                checkpoints: (self.checkpoints.clone())
                    .context("a unit was replayed without checkpoints")?,
            })),
        };
        Ok(UnitResult {
            unit_id,
            output,
            reused: true,
            staged: None,
            known: Some(known),
        })
    }

    /// Checks the output of a worker, and prepares its checkpoint.
    fn finish_run(
        &mut self,
        index: usize,
        mut item: AnalysisWorkItem,
        mut output: WorkerOutput,
    ) -> Result<UnitResult> {
        let AnalysisExecutionContext {
            root, cancellation, ..
        } = *self.context;
        let Self {
            validate_inputs,
            checkpoints,
            progress,
            read_witness,
            key_records,
            replayed_digests,
            ..
        } = self;
        // A partial checkpoint is the same verbatim stream as a complete one:
        // replay re-emits its diagnostics and incomplete coverage unchanged.
        let (reusability, mut diagnosis) = assess_output(item.request.as_ref(), &output);
        // A syntax answer counts only while the inputs it was computed from
        // are still those of the plan; it is kept before the witness is
        // stripped.
        if read_witness.asked(index) {
            let current = validate_inputs(&item, AnalysisInputValidation::CheckpointWrite);
            read_witness.record_answers(index, !current, &output);
        }
        let witnessed = if output.error.is_none() && reusability.reusable() {
            read_witness.finalize(index, &mut item, &output, checkpoints.as_deref(), root)
        } else {
            Ok(())
        };
        // Replay never reads the read witness, and ingestion and verification
        // drop it; without it a stored line is no longer than the worker's
        // line would be without the cache.
        let witnessed = witnessed.and_then(|()| match item.read_witness {
            Some(_) => crate::analysis_read_witness::strip_witness(&mut output.events)
                .map_err(|_| "witness-unreadable"),
            None => Ok(()),
        });
        let (staged, disposition) = match witnessed
            .map_err(|reason| format!("not-stored:{reason}"))
            .and_then(|()| {
                stage_unit_checkpoint(
                    checkpoints.as_deref(),
                    &item,
                    &output,
                    &reusability,
                    cancellation.is_cancelled(),
                    || validate_inputs(&item, AnalysisInputValidation::CheckpointWrite),
                )
            }) {
            Ok(staged) => (Some(staged), checkpoint_disposition(false, &reusability)),
            Err(disposition) => (None, disposition),
        };
        diagnosis.checkpoint = disposition;
        if let (Some(checkpoints), Some((replayed_key, replayed))) =
            (&checkpoints, replayed_digests.remove(&index))
        {
            let equal = output.error.is_none() && verification_digest(&output.events) == replayed;
            if !equal {
                tracing::warn!(
                    unit_id = item.unit_id,
                    "checkpoint differs from a fresh run"
                );
                // 再実行が不完全な場合や Web の読み取り内容で保存先が変わる場合、
                // 通常の commit では古い結果を置換できない。新結果の公開は Store 受理後に限る。
                checkpoints.invalidate(&replayed_key)?;
            }
            diagnosis.checkpoint = if equal {
                "verified-equal"
            } else {
                "verified-differs"
            }
            .into();
        }
        if let (Some(checkpoints), Some(record)) = (&checkpoints, key_record(&item)) {
            diagnosis.rerun_reasons = rerun_reasons(
                checkpoints.read_unit_key_record(&record.unit).as_ref(),
                &record.key,
                &record.parts,
            );
            if staged.is_some() {
                key_records.insert(index, record);
            }
        }
        let (known, staged_events) = staged
            .as_ref()
            .filter(|_| self.options.known.is_some())
            .map(|staged| {
                let events = staged.stored.clone();
                let known = known_checkpoint(&output, events, &reusability, &diagnosis);
                (Arc::new(known), staged.events())
            })
            .unzip();
        progress.units[index].diagnosis = Some(diagnosis);
        Ok(UnitResult {
            unit_id: item.unit_id,
            output: UnitOutput::Read(output, staged_events),
            reused: false,
            staged,
            known,
        })
    }

    /// Starts to take the result of the next unit ahead if its worker still
    /// writes a large one.
    fn start_ahead(&mut self) {
        if self.ahead.is_none()
            && let Some(arriving) = self.arriving.remove(&self.ingested)
        {
            self.slots.keep_store_busy();
            self.ahead = Some(FinishedEvents::of(arriving));
        }
    }

    /// Goes on with what is left of the result that is taken ahead.
    fn go_on_ahead(&mut self, finished: Option<FinishedEvents>) {
        self.ahead = finished;
        if self.ahead.is_none() {
            self.slots.store_is_free();
        }
    }

    /// What happens next to a running unit. `None` when none runs.
    async fn next_news(&mut self) -> Option<UnitNews> {
        loop {
            tokio::select! {
                biased;
                Some(notice) = self.noticed_starts.recv() => self.note_start(notice),
                // Before a finished unit: this thread is the only one that can
                // use the Store.
                () = async {
                    match &mut self.ahead {
                        Some(finished) => finished.news().await,
                        None => std::future::pending().await,
                    }
                } => return self.ahead.take().map(UnitNews::Ahead),
                Some((index, events)) = self.noticed_streams.recv() => {
                    // The notice of a unit that finished right away may come late.
                    if self.running_units.values().any(|unit| unit.index == index) {
                        self.arriving.insert(index, events);
                        self.start_ahead();
                    }
                }
                result = self.running.join_next_with_id(),
                    if self.ahead.is_none() || !self.running.is_empty() => {
                    return result.map(|result| UnitNews::Finished(Box::new(result)));
                }
            }
        }
    }

    /// Runs `ingest` on this thread while the schedule goes on in another, so a
    /// large result that the Store takes holds back neither the workers nor the
    /// checks of what they return. Answers with both outcomes.
    fn work_beside<T>(&mut self, ingest: impl FnOnce() -> T) -> (T, Result<()>) {
        let runtime = tokio::runtime::Handle::current();
        let task_locals = ScheduleTaskLocals::current();
        let (ingesting, ingested) = oneshot::channel();
        std::thread::scope(|scope| {
            let schedule =
                scope.spawn(|| task_locals.scope(|| runtime.block_on(self.work_until(ingested))));
            let result = {
                // The schedule stops when this is dropped, also by a panic.
                let _ingesting = ingesting;
                ingest()
            };
            (result, joined(schedule))
        })
    }

    async fn work_until(&mut self, mut ingested: oneshot::Receiver<()>) -> Result<()> {
        loop {
            self.prepare_units()?;
            tokio::select! {
                biased;
                _ = &mut ingested => return Ok(()),
                Some(news) = self.next_news() => if let UnitNews::Finished(result) = news {
                    self.finish_task(*result)?;
                },
            }
        }
    }
}

fn failed_task_output(adapter: AdapterKind, error: &JoinError) -> WorkerOutput {
    WorkerOutput {
        error: Some(format!("analysis unit task failed: {error}")),
        failure_kind: Some(if error.is_panic() {
            crate::worker::WorkerFailureKind::TaskPanic
        } else {
            crate::worker::WorkerFailureKind::Cancelled
        }),
        ..WorkerOutput::empty(adapter)
    }
}

/// The stage of a unit whose worker may run more units of that stage.
fn kept_worker_stage(item: &AnalysisWorkItem) -> Option<&str> {
    (item.spec.adapter == AdapterKind::Web)
        .then(|| crate::analysis_read_witness::stage(item))
        .flatten()
}

/// The environment variable that names the cache which the units of one scan
/// share.
fn scan_cache_env(
    item: &AnalysisWorkItem,
    binding: Option<&ReferenceBinding>,
) -> Option<&'static str> {
    match item.spec.adapter {
        AdapterKind::Go if binding.is_some() => Some(GO_BUILD_CACHE_ENV),
        AdapterKind::Web if item.request.is_some() => Some(WEB_SCAN_CACHE_ENV),
        _ => None,
    }
}

/// What `item` is keyed by, recorded under its plan unit, stage and chunk
/// position (`<unit>:<stage>:<chunk_index>`): chunk IDs change when a file is
/// added or removed, while the position of a stage's only chunk does not.
fn key_record(item: &AnalysisWorkItem) -> Option<UnitKeyRecord> {
    let key = item.checkpoint_key.clone()?;
    let unit = item
        .request
        .as_ref()
        .and_then(|request| {
            Some((
                request["unit_id"].as_str()?,
                request["stage"].as_str()?,
                request["chunk_index"].as_u64().unwrap_or(0),
            ))
        })
        .map_or_else(
            || key.unit_id.clone(),
            |(unit, stage, chunk)| format!("{unit}:{stage}:{chunk}"),
        );
    Some(UnitKeyRecord {
        contract: UNIT_KEY_RECORD_CONTRACT.into(),
        unit,
        key,
        parts: item.key_parts.clone(),
    })
}

/// The last chunk of the stage before each unit. A later stage may run
/// alongside other units, but only after that chunk; see
/// [`starts_after_ingestion`].
fn stage_prerequisites(work: &[AnalysisWorkItem]) -> Result<Vec<Option<usize>>> {
    let mut last = BTreeMap::new();
    for (index, item) in work.iter().enumerate() {
        if let Some(request) = &item.request
            && let (Some(unit), Some(stage)) =
                (request["unit_id"].as_str(), request["stage"].as_str())
        {
            last.insert((unit, stage), index);
        }
    }
    work.iter()
        .enumerate()
        .map(|(index, item)| {
            let Some(request) = &item.request else {
                return Ok(None);
            };
            let unit = request["unit_id"].as_str().unwrap_or_default();
            let prior: &[&str] = match request["stage"].as_str() {
                Some("typed") => &["syntax"],
                Some("semantic") => &["syntax", "typed"],
                _ => &[],
            };
            let previous = prior
                .iter()
                .filter_map(|stage| last.get(&(unit, *stage)))
                .max()
                .copied();
            anyhow::ensure!(
                previous.is_none_or(|previous| previous < index),
                "analysis schedule has an out-of-order stage prerequisite"
            );
            Ok(previous)
        })
        .collect()
}

/// Whether the unit may start only after the Store has taken the stage before
/// it: Go builds SSA once the typed checkpoint has reached its durable
/// boundary, and its key binds what ingestion recorded about the typed units
/// ([`bind_reference_fingerprints`]). The other stages read no more than the output of that last chunk.
fn starts_after_ingestion(item: &AnalysisWorkItem) -> bool {
    item.spec.adapter == AdapterKind::Go && stage(item) == Some("semantic")
}

/// Digest of a unit's events without what differs between a replay and a
/// fresh run of the same output: the read witness and the context echo,
/// which replay of a witnessed checkpoint does not compare.
fn verification_digest(events: &WorkerEvents) -> String {
    let mut hasher = Sha256::new();
    for event in events.as_encoded() {
        match serde_json::from_str::<Value>(event.as_json()) {
            Ok(mut value) => {
                if let Some(properties) = value["profile"]["properties"].as_object_mut() {
                    properties.remove("analysis_context_fingerprint");
                    for key in crate::analysis_read_witness::WITNESS_PROPERTIES {
                        properties.remove(key);
                    }
                }
                hasher.update(value.to_string());
            }
            Err(_) => hasher.update(event.as_json()),
        }
        hasher.update(b"\n");
    }
    format!("{:x}", hasher.finalize())
}

/// Serialize a unit's stream without publishing it, or say why it is not
/// stored. A protocol-valid stream can still be rejected by the Store's
/// cross-unit integrity and coverage checks, so it is committed only after
/// ingestion.
fn stage_unit_checkpoint(
    checkpoints: Option<&UnitCheckpointStore>,
    item: &AnalysisWorkItem,
    output: &WorkerOutput,
    reusability: &CheckpointReusability,
    cancelled: bool,
    inputs_unchanged: impl FnOnce() -> bool,
) -> std::result::Result<StagedUnitCheckpoint, String> {
    let Some(checkpoints) = checkpoints else {
        return Err("not-stored:cache-disabled".into());
    };
    let Some(key) = &item.checkpoint_key else {
        return Err("not-stored:no-checkpoint-key".into());
    };
    let not_stored = if output.error.is_some() {
        "worker-failed"
    } else if let CheckpointReusability::Rejected(reason) = reusability {
        reason
    } else if cancelled {
        "cancelled"
    } else if !package_semantic_checkpoint_bound(item) {
        "reference-unbound"
    } else if !inputs_unchanged() {
        "inputs-changed"
    } else {
        match checkpoints.stage_encoded(key, &output.events) {
            Ok(Some(staged)) => return Ok(staged),
            Ok(None) => "checkpoint-size-limit",
            Err(error) => {
                tracing::warn!(unit_id = item.unit_id, %error, "analysis unit checkpoint could not be staged");
                "stage-failed"
            }
        }
    };
    Err(format!("not-stored:{not_stored}"))
}

/// Checkpoint eligibility and diagnosis of a worker output. It parses only
/// profile declarations, completions and diagnostics, once for both.
fn assess_output(
    request: Option<&Value>,
    output: &WorkerOutput,
) -> (CheckpointReusability, AnalysisUnitDiagnosis) {
    // The files say why the syntax of a Web unit is incomplete.
    let is_web = output.adapter == AdapterKind::Web;
    let events = output
        .events
        .select(|name| {
            (is_web && name == "file_completed")
                || matches!(
                    name,
                    "profile_declared" | "profile_completed" | "scan_completed" | "diagnostic"
                )
        })
        .collect::<Vec<_>>();
    let reusability = checkpoint_reusability(request, &events);
    let diagnosis =
        diagnose_worker_events(&events, &output.events, stream_semantic_complete(&events));
    (reusability, diagnosis)
}

/// A complete stage is always reusable.  An incomplete Web semantic stage, or
/// Go typed or semantic stage, is reusable only when every reason it reports is
/// derived from the checkpoint key's inputs; every other incomplete stage
/// re-runs.
fn checkpoint_reusability(request: Option<&Value>, events: &[Value]) -> CheckpointReusability {
    if semantic_checkpoint_complete(request, events) {
        return CheckpointReusability::Complete;
    }
    match request.and_then(|request| request["stage"].as_str()) {
        Some("typed" | "semantic") if is_partial_go_checkpoint(events) => {
            CheckpointReusability::Partial
        }
        Some("semantic") => match partial_semantic_checkpoint(events) {
            Ok(()) => CheckpointReusability::Partial,
            Err(reason) => CheckpointReusability::Rejected(reason),
        },
        _ => CheckpointReusability::Rejected("stage-incomplete".into()),
    }
}

/// A successful protocol stream can still contain a typed graph after SSA or
/// semantic extraction failed. Keep that useful graph, but don't treat the
/// incomplete analysis as a complete one.
fn semantic_checkpoint_complete(request: Option<&Value>, events: &[Value]) -> bool {
    let stage = request.and_then(|request| request["stage"].as_str());
    if stage == Some("typed") {
        let declared = events
            .iter()
            .filter(|event| event["event"] == "profile_declared")
            .map(|event| (&event["profile"]["id"], &event["profile"]["properties"]))
            .collect::<Vec<_>>();
        let complete = |event: &Value| {
            event["coverage"]["completeness"]
                .as_array()
                .is_some_and(|levels| {
                    levels.iter().any(|level| level == "syntax-complete")
                        && !levels.iter().any(|level| level == "semantic-complete")
                })
        };
        let profiles = events
            .iter()
            .filter(|event| event["event"] == "profile_completed")
            .collect::<Vec<_>>();
        return !profiles.is_empty()
            && profiles.iter().all(|event| {
                complete(event)
                    && declared.iter().any(|(id, properties)| {
                        **id == event["profile_id"]
                            && properties["go_typed_stage_complete"] == "true"
                            && properties["analysis_stage"] == "typed"
                    })
            })
            && events
                .iter()
                .any(|event| event["event"] == "scan_completed" && complete(event));
    }
    stage != Some("semantic") || stream_semantic_complete(events)
}

/// Whether every profile completion and the scan completion claim
/// `semantic-complete`.
fn stream_semantic_complete(events: &[Value]) -> bool {
    let complete = |event: &Value| {
        event["coverage"]["completeness"]
            .as_array()
            .is_some_and(|levels| levels.iter().any(|level| level == "semantic-complete"))
    };
    let profiles = events
        .iter()
        .filter(|event| event["event"] == "profile_completed")
        .collect::<Vec<_>>();
    !profiles.is_empty()
        && profiles.into_iter().all(complete)
        && events
            .iter()
            .any(|event| event["event"] == "scan_completed" && complete(event))
}

fn inventory_unchanged(path: &Path, expected: &[u8]) -> bool {
    use std::io::Read;
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() != expected.len() as u64 {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut observed = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut observed)
        .is_ok()
        && observed == expected
}

/// `replayed`: a checkpoint keyed by what its run read may come from a run
/// with another full context, which its echoed context fingerprint names.
fn validate_unit_output(
    item: &AnalysisWorkItem,
    output: &WorkerOutput,
    replayed: bool,
) -> Result<()> {
    let Some(request) = item.request.as_ref() else {
        return Ok(());
    };
    let contract = request["contract_version"]
        .as_str()
        .context("analysis request has no contract")?;
    let unit_id = request["unit_id"]
        .as_str()
        .context("analysis request has no unit id")?;
    let unit_root = request["unit_root"]
        .as_str()
        .context("analysis request has no unit root")?;
    let stage = request["stage"]
        .as_str()
        .context("analysis request has no stage")?;
    let paths = request["source_paths"]
        .as_array()
        .context("analysis request has no source scope")?
        .iter()
        .filter_map(Value::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    let prefix = format!("{unit_root}/");
    let batched = contract == crate::analysis_schedule::SOURCE_BATCH_CONTRACT;
    let auxiliary = request["auxiliary_paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    let manifest = if unit_root == "." {
        "go.mod".to_owned()
    } else {
        format!("{unit_root}/go.mod")
    };
    let owns = |path: &str| {
        paths.contains(path)
            || auxiliary.contains(path)
            || (!batched
                && (path == manifest
                    || (unit_root == "." && path == "go.work")
                    || ((path.ends_with(".s") || path.ends_with(".S"))
                        && (unit_root == "." || path.starts_with(&prefix)))))
    };
    // Only these events are checked; the rest of a large stream stays compact.
    let checked = output.events.select(|name| {
        matches!(
            name,
            "profile_declared" | "file_completed" | "dependency_site"
        )
    });
    for event in checked {
        match event["event"].as_str() {
            Some("profile_declared") => {
                let properties = &event["profile"]["properties"];
                for (key, expected) in [
                    ("analysis_unit_contract", contract),
                    ("analysis_unit_id", unit_id),
                    ("analysis_unit_root", unit_root),
                    ("analysis_stage", stage),
                ] {
                    if properties[key].as_str() != Some(expected) {
                        anyhow::bail!(
                            "worker profile is not bound to the requested analysis unit ({key})"
                        );
                    }
                }
                if batched {
                    for (property, field) in [
                        ("analysis_chunk_id", "chunk_id"),
                        ("analysis_context_fingerprint", "context_fingerprint"),
                    ] {
                        if replayed
                            && item.read_witness.is_some()
                            && property == "analysis_context_fingerprint"
                        {
                            continue;
                        }
                        if properties[property].as_str() != request[field].as_str()
                            || properties[property].as_str().is_none()
                        {
                            anyhow::bail!(
                                "worker profile is not bound to the requested source batch ({property})"
                            );
                        }
                    }
                    for (property, field) in [
                        ("analysis_chunk_index", "chunk_index"),
                        ("analysis_chunk_count", "chunk_count"),
                    ] {
                        if properties[property]
                            .as_str()
                            .and_then(|value| value.parse::<u64>().ok())
                            != request[field].as_u64()
                            || request[field].as_u64().is_none()
                        {
                            anyhow::bail!(
                                "worker profile has mismatched source batch cardinality ({property})"
                            );
                        }
                    }
                }
            }
            Some("file_completed") => {
                if !event["path"].as_str().is_some_and(owns) {
                    anyhow::bail!("worker file coverage escapes the requested analysis unit");
                }
            }
            Some("dependency_site") => {
                if event["site"]["evidence"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|evidence| evidence["path"].as_str())
                    .any(|path| !owns(path))
                {
                    anyhow::bail!("worker dependency source escapes the requested analysis unit");
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::AdapterKind;
    use serde_json::json;

    struct AdvancingAnalysisClock {
        epoch: Instant,
        step: Duration,
        ticks: std::sync::atomic::AtomicU64,
    }

    impl AdvancingAnalysisClock {
        fn new(step: Duration) -> Self {
            Self {
                epoch: Instant::now(),
                step,
                ticks: std::sync::atomic::AtomicU64::new(0),
            }
        }

        fn elapsed(&self) -> Duration {
            self.step
                .saturating_mul(self.ticks.load(std::sync::atomic::Ordering::Relaxed) as u32)
        }
    }

    impl AnalysisClock for AdvancingAnalysisClock {
        fn now(&self) -> Instant {
            let tick = self
                .ticks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.epoch
                .checked_add(self.step.saturating_mul(tick as u32))
                .expect("test clock must remain representable")
        }
    }

    fn observed_unit(unit_id: &str, adapter: &str, status: &str) -> AnalysisUnitProgress {
        AnalysisUnitProgress {
            unit_id: unit_id.to_owned(),
            adapter: adapter.to_owned(),
            status: status.to_owned(),
            reused: false,
            stage: "repository".to_owned(),
            duration_ms: 0,
            protocol_events: 0,
            failure_reason: None,
            loader: BTreeMap::new(),
            diagnosis: None,
        }
    }

    #[tokio::test]
    async fn unit_slot_progress_updates_only_its_unit_of_the_observed_scan() {
        let observer = AnalysisProgressObserver::default();
        observe_analysis_progress(observer.clone(), async {
            publish_progress(&AnalysisExecutionProgress {
                units: vec![
                    observed_unit("web-unit", "web", "completed"),
                    observed_unit("rust-unit", "rust", "failed"),
                ],
                stop_reason: None,
            });
            let mut retry = AnalysisExecutionProgress {
                units: vec![observed_unit("rust-unit", "rust", "queued")],
                stop_reason: None,
            };
            observe_analysis_unit_slot(1, async {
                publish_progress(&retry);
                assert_eq!(observer.counts(), (1, 2));
                retry.units[0].status = "completed".to_owned();
                publish_unit_progress(&retry, 0);
                assert_eq!(observer.counts(), (2, 2));
                publish_progress(&retry);
            })
            .await;
            // A progress record for another unit never lands in the slot.
            observe_analysis_unit_slot(0, async {
                publish_progress(&AnalysisExecutionProgress {
                    units: vec![observed_unit("rust-unit", "rust", "running")],
                    stop_reason: None,
                });
            })
            .await;
        })
        .await;
        let observed = observer.snapshot();
        assert_eq!(observed.units.len(), 2);
        assert_eq!(observed.units[0].unit_id, "web-unit");
        assert_eq!(observed.units[0].status, "completed");
        assert_eq!(observed.units[1].unit_id, "rust-unit");
        assert_eq!(observed.units[1].status, "completed");
    }

    #[tokio::test]
    async fn replacement_progress_appends_after_the_units_of_the_observed_scan() {
        let observer = AnalysisProgressObserver::default();
        let mut base = AnalysisExecutionProgress {
            units: vec![
                observed_unit("rust-unit", "rust", "completed"),
                observed_unit("web-batch", "web", "failed"),
                observed_unit("web-other", "web", "completed"),
            ],
            stop_reason: None,
        };
        observe_analysis_progress(observer.clone(), async {
            publish_progress(&base);
            base.units[1]
                .loader
                .insert("analysis_resplit".to_owned(), "superseded".to_owned());
            let mut replacements = AnalysisExecutionProgress {
                units: vec![
                    observed_unit("web-batch-1", "web", "queued"),
                    observed_unit("web-batch-2", "web", "queued"),
                ],
                stop_reason: None,
            };
            observe_analysis_replacement_units(&base, async {
                // The base is published before any replacement runs.
                assert_eq!(
                    observer.snapshot().units[1].loader.get("analysis_resplit"),
                    Some(&"superseded".to_owned())
                );
                publish_progress(&replacements);
                assert_eq!(observer.counts(), (3, 5));
                replacements.units[1].status = "completed".to_owned();
                publish_unit_progress(&replacements, 1);
                assert_eq!(observer.counts(), (4, 5));
                // A progress record for another unit never lands at its offset.
                publish_unit_progress(
                    &AnalysisExecutionProgress {
                        units: vec![observed_unit("rust-unit", "rust", "running")],
                        stop_reason: None,
                    },
                    0,
                );
                replacements.units[0].status = "completed".to_owned();
                publish_progress(&replacements);
            })
            .await;
        })
        .await;
        let observed = observer.snapshot();
        assert_eq!(
            observed
                .units
                .iter()
                .map(|unit| (unit.unit_id.as_str(), unit.status.as_str()))
                .collect::<Vec<_>>(),
            [
                ("rust-unit", "completed"),
                ("web-batch", "failed"),
                ("web-other", "completed"),
                ("web-batch-1", "completed"),
                ("web-batch-2", "completed"),
            ]
        );
    }

    #[tokio::test]
    async fn progress_observers_are_isolated_between_concurrent_scan_futures() {
        let first = AnalysisProgressObserver::default();
        let second = AnalysisProgressObserver::default();
        let run = |id: &'static str| async move {
            let mut progress = AnalysisExecutionProgress {
                units: vec![AnalysisUnitProgress {
                    unit_id: id.to_owned(),
                    adapter: "web".to_owned(),
                    status: "running".to_owned(),
                    reused: false,
                    stage: "syntax".to_owned(),
                    duration_ms: 0,
                    protocol_events: 0,
                    failure_reason: None,
                    loader: BTreeMap::new(),
                    diagnosis: None,
                }],
                stop_reason: None,
            };
            publish_progress(&progress);
            tokio::task::yield_now().await;
            progress.units[0].status = "completed".to_owned();
            publish_unit_progress(&progress, 0);
        };
        tokio::join!(
            observe_analysis_progress(first.clone(), run("first")),
            observe_analysis_progress(second.clone(), run("second"))
        );
        assert_eq!(first.snapshot().units[0].unit_id, "first");
        assert_eq!(second.snapshot().units[0].unit_id, "second");
        assert_eq!(first.counts(), (1, 1));
        assert_eq!(second.counts(), (1, 1));
        assert_eq!(first.revision(), 2);
        publish_progress(&AnalysisExecutionProgress::default());
        assert_eq!(first.counts(), (1, 1));
    }

    #[tokio::test]
    async fn explicit_budget_cancels_and_dropped_or_absent_budgets_do_not() {
        let cancellation = CancellationToken::new();
        let guard = ScanBudgetGuard::start(Some(1), &cancellation);
        tokio::time::timeout(Duration::from_secs(3), cancellation.cancelled())
            .await
            .unwrap();
        assert!(cancellation.is_budget_exhausted());
        drop(guard);
        let active = CancellationToken::new();
        assert!(ScanBudgetGuard::start(None, &active).is_none());
        let start = Instant::now();
        drop(ScanBudgetGuard::start(Some(300), &active));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(!active.is_cancelled());
    }

    #[tokio::test]
    async fn progressing_scheduler_outlives_legacy_aggregate_deadline_with_fake_clock() -> Result<()>
    {
        const LEGACY_AGGREGATE_DEADLINE: Duration = Duration::from_secs(300);

        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let worker = temp.path().join("worker.mjs");
        std::fs::write(
            &worker,
            r#"
import fs from 'node:fs';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const request = JSON.parse(fs.readFileSync(arg('--analysis-unit'), 'utf8'));
const common = { protocol_version:'1.0', scan_id:arg('--scan-id'), adapter:'go', adapter_version:'0.1.0' };
const coverage = { profiles:1, files_discovered:0, files_analyzed:0, files_skipped:0, dependency_sites:0, resolved:0, candidates:0, external:0, unresolved:0, unsupported_syntax:0, project_code_executed:false, completeness:['syntax-complete'], reasons:[] };
const profile = { id:'go:'+request.unit_id, language:'go', features:[], environment:{}, properties:{ analysis_unit_contract:request.contract_version, analysis_unit_id:request.unit_id, analysis_unit_root:request.unit_root, analysis_stage:request.stage } };
for (const event of [
  { event:'scan_started', seq:1, root:arg('--root'), project_code_executed:false, safe_mode:true },
  { event:'profile_declared', seq:2, profile },
  { event:'profile_completed', seq:3, profile_id:profile.id, coverage },
  { event:'scan_completed', seq:4, coverage },
]) console.log(JSON.stringify({...common, ...event}));
"#,
        )?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: "node".into(),
            leading_args: vec![worker.clone().into_os_string()],
            display: "fake-clock scheduler fixture".into(),
            artifact_path: worker,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let work = || {
            (0..4)
                .map(|index| {
                    let unit_id = format!("unit-{index}");
                    AnalysisWorkItem {
                        read_witness: None,
                        key_parts: BTreeMap::new(),
                        unit_id: unit_id.clone(),
                        request: Some(json!({
                            "contract_version":"depgraph-analysis-unit-v1",
                            "unit_id":unit_id,
                            "unit_root":".",
                            "stage":"syntax",
                            "source_paths":[]
                        })),
                        checkpoint_key: None,
                        spec: spec.clone(),
                    }
                })
                .collect::<Vec<_>>()
        };
        let config = Config::default();
        assert_eq!(config.scan.total_budget_seconds, None);
        let cancellation = CancellationToken::new();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "fake-clock-progress",
            config: &config,
            cache_mode: ScanCacheMode::Disabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let store_path = temp.path().join("store.sqlite");
        let mut store = Store::open(&store_path)?;
        let clock = AdvancingAnalysisClock::new(Duration::from_secs(600));
        let progress = execute_analysis_units_with_clock(
            &mut store,
            &context,
            work(),
            &clock,
            |_, _, output| Ok(output.error.is_none()),
            |_, _| true,
            ExecutionOptions::default(),
        )
        .await?;

        assert!(
            clock.elapsed() > LEGACY_AGGREGATE_DEADLINE,
            "fixture must advance beyond the removed aggregate deadline"
        );
        assert!(!cancellation.is_cancelled());
        assert_eq!(progress.stop_reason, None);
        assert_eq!(progress.units.len(), 4);
        assert!(progress.units.iter().all(|unit| unit.status == "completed"));
        assert!(
            progress
                .units
                .iter()
                .all(|unit| { unit.duration_ms >= LEGACY_AGGREGATE_DEADLINE.as_millis() as u64 })
        );

        let mut explicit_config = config.clone();
        explicit_config.scan.total_budget_seconds = Some(300);
        let explicit_cancellation = CancellationToken::new();
        let explicit_context = AnalysisExecutionContext {
            root: &root,
            scan_id: "fake-clock-explicit-budget",
            config: &explicit_config,
            cache_mode: ScanCacheMode::Disabled,
            cancellation: &explicit_cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let explicit_store_path = temp.path().join("explicit-budget.sqlite");
        let mut explicit_store = Store::open(&explicit_store_path)?;
        let explicit_clock = AdvancingAnalysisClock::new(Duration::from_secs(600));
        let explicit = execute_analysis_units_with_clock(
            &mut explicit_store,
            &explicit_context,
            work(),
            &explicit_clock,
            |_, _, output| Ok(output.error.is_none()),
            |_, _| true,
            ExecutionOptions::default(),
        )
        .await?;
        assert!(explicit_clock.elapsed() > LEGACY_AGGREGATE_DEADLINE);
        assert!(explicit_cancellation.is_budget_exhausted());
        assert_eq!(
            explicit.stop_reason.as_deref(),
            Some("total-budget-exceeded")
        );
        assert!(explicit.units.iter().all(|unit| unit.status == "cancelled"));
        Ok(())
    }

    #[test]
    fn incomplete_semantics_remain_readable_but_are_not_reused() {
        let request = json!({"stage":"semantic"});
        let mut events = vec![
            json!({"event":"node_upsert","node":{"id":"typed-target"}}),
            json!({"event":"profile_completed","coverage":{"completeness":["syntax-complete"]}}),
            json!({"event":"scan_completed","coverage":{"completeness":["syntax-complete"]}}),
        ];
        let original = events.clone();
        assert!(!semantic_checkpoint_complete(Some(&request), &events));
        assert_eq!(
            events, original,
            "eligibility must not discard the typed graph"
        );
        for event in &mut events[1..] {
            event["coverage"]["completeness"] = json!(["semantic-complete"]);
        }
        assert!(semantic_checkpoint_complete(Some(&request), &events));
        events.push(json!({"event":"profile_completed","coverage":{"completeness":[]}}));
        assert!(!semantic_checkpoint_complete(Some(&request), &events));
        assert!(semantic_checkpoint_complete(
            Some(&json!({"stage":"syntax"})),
            &original
        ));
    }

    #[test]
    fn diagnosis_reports_the_streams_semantic_completeness_without_a_unit_request() {
        let events = vec![
            json!({"event":"profile_completed","coverage":{"completeness":["syntax-complete","semantic-complete"]}}),
            json!({"event":"scan_completed","coverage":{"completeness":["syntax-complete","semantic-complete"]}}),
        ];
        let output = WorkerOutput {
            adapter: AdapterKind::Rust,
            events: events.into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        let (reusability, diagnosis) = assess_output(None, &output);
        assert_eq!(reusability, CheckpointReusability::Complete);
        let Some(facts) = diagnosis.worker else {
            panic!("a non-empty stream must produce worker facts");
        };
        assert!(facts.semantic_complete);
    }

    #[test]
    fn typed_checkpoint_requires_a_completed_typed_graph_without_claiming_ssa() {
        let request = json!({"stage":"typed"});
        let events = vec![
            json!({"event":"profile_declared","profile":{"id":"typed-profile","properties":{
                "analysis_stage":"typed","go_typed_stage_complete":"true"}}}),
            json!({"event":"node_upsert","node":{"id":"typed-target"}}),
            json!({"event":"profile_completed","profile_id":"typed-profile","coverage":{"completeness":["syntax-complete"]}}),
            json!({"event":"scan_completed","coverage":{"completeness":["syntax-complete"]}}),
        ];
        assert!(semantic_checkpoint_complete(Some(&request), &events));
        let mut incomplete = events.clone();
        incomplete[0]["profile"]["properties"]["go_typed_stage_complete"] = json!("false");
        assert!(!semantic_checkpoint_complete(Some(&request), &incomplete));
        let mut wrong_profile = events.clone();
        wrong_profile[2]["profile_id"] = json!("other-profile");
        assert!(!semantic_checkpoint_complete(
            Some(&request),
            &wrong_profile
        ));
        let mut overclaimed = events.clone();
        overclaimed[3]["coverage"]["completeness"] =
            json!(["syntax-complete", "semantic-complete"]);
        assert!(!semantic_checkpoint_complete(Some(&request), &overclaimed));
        assert!(!semantic_checkpoint_complete(Some(&request), &events[..3]));
    }

    #[test]
    fn each_chunk_of_a_stage_keeps_its_own_key_record() {
        let chunk = |chunk_id: &str, chunk_index: u64| AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: format!("web:app:semantic:{chunk_id}"),
            request: Some(json!({"unit_id":"web:app","stage":"semantic",
                "chunk_id":chunk_id,"chunk_index":chunk_index})),
            checkpoint_key: Some(UnitCheckpointKey {
                unit_id: format!("web:app:semantic:{chunk_id}"),
                input_digest: "input".into(),
                execution_digest: "worker".into(),
                root_digest: "root".into(),
                reference_digest: None,
                lockfile_digest: None,
                declaration_digest: None,
            }),
            spec: WorkerSpec {
                adapter: AdapterKind::Web,
                program: "web-worker".into(),
                leading_args: vec![],
                display: "fixture".into(),
                artifact_path: "web-worker".into(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            },
        };
        let unit = |item: AnalysisWorkItem| key_record(&item).map(|record| record.unit);
        assert_eq!(unit(chunk("a", 0)).as_deref(), Some("web:app:semantic:0"));
        assert_eq!(unit(chunk("b", 1)).as_deref(), Some("web:app:semantic:1"));
        // A chunk ID that changes with the file set keeps the chunk's record.
        assert_eq!(unit(chunk("c", 0)), unit(chunk("a", 0)));
    }

    #[test]
    fn unit_output_cannot_claim_another_units_profile_or_source_coverage() -> Result<()> {
        let item = AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: "unit:syntax".into(),
            request: Some(
                json!({"contract_version":"depgraph-analysis-unit-v1", "unit_id":"unit",
                "unit_root":"app", "stage":"syntax", "source_paths":["app/main.go"]}),
            ),
            checkpoint_key: None,
            spec: WorkerSpec {
                adapter: AdapterKind::Go,
                program: "go-worker".into(),
                leading_args: vec![],
                display: "fixture".into(),
                artifact_path: "go-worker".into(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            },
        };
        let mut events = vec![
            json!({"event":"profile_declared", "profile":{"properties": {
            "analysis_unit_contract":"depgraph-analysis-unit-v1", "analysis_unit_id":"unit",
            "analysis_unit_root":"app", "analysis_stage":"syntax"}}}),
            json!({"event":"file_completed", "path":"app/main.go"}),
        ];
        let mut output = WorkerOutput {
            adapter: AdapterKind::Go,
            events: events.clone().into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        validate_unit_output(&item, &output, false)?;
        events[1]["path"] = json!("other/main.go");
        output.events = events.clone().into();
        assert!(validate_unit_output(&item, &output, false).is_err());
        events[1]["path"] = json!("app/main.go");
        events[0]["profile"]["properties"]["analysis_unit_id"] = json!("other");
        output.events = events.into();
        assert!(validate_unit_output(&item, &output, false).is_err());
        let directory = tempfile::tempdir()?;
        let inventory = directory.path().join("inventory.json");
        std::fs::write(&inventory, b"original")?;
        assert!(inventory_unchanged(&inventory, b"original"));
        std::fs::write(&inventory, b"modified")?;
        assert!(!inventory_unchanged(&inventory, b"original"));
        Ok(())
    }

    fn typed_fixture(temp: &tempfile::TempDir) -> Result<impl Fn(&str) -> AnalysisWorkItem> {
        let worker = temp.path().join("worker.mjs");
        let typed_saved = temp.path().join("typed-saved");
        let retry = temp.path().join("retry");
        let executions = temp.path().join("executions");
        let script = r#"
import fs from 'node:fs';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const request = JSON.parse(fs.readFileSync(arg('--analysis-unit'), 'utf8'));
fs.appendFileSync(EXECUTIONS, request.stage + '\n');
if (request.stage === 'typed') await new Promise(resolve => setTimeout(resolve, 150));
if (request.stage === 'semantic') {
  if (!fs.existsSync(TYPED_SAVED)) { console.error('SSA started before typed ingestion'); process.exit(2); }
  if (!fs.existsSync(RETRY)) process.exit(1);
}
const common = { protocol_version:'1.0',scan_id:arg('--scan-id'),adapter:'go',adapter_version:'0.1.0' };
const coverage = { profiles:1,files_discovered:0,files_analyzed:0,files_skipped:0,dependency_sites:0,resolved:0,candidates:0,external:0,unresolved:0,unsupported_syntax:0,project_code_executed:false,completeness:['syntax-complete'],reasons:[] };
const properties = { analysis_unit_contract:request.contract_version,analysis_unit_id:request.unit_id,analysis_unit_root:request.unit_root,analysis_stage:request.stage,analysis_chunk_id:request.chunk_id,analysis_chunk_index:'0',analysis_chunk_count:'1',analysis_context_fingerprint:'context',go_typed_stage_complete:request.stage === 'typed' && !fs.existsSync(INCOMPLETE) ? 'true' : 'false' };
const profile = { id:'go:'+request.stage,language:'go',features:[],environment:{},properties };
const events = [
 {event:'scan_started',seq:1,root:arg('--root'),project_code_executed:false,safe_mode:true},
 {event:'profile_declared',seq:2,profile},
 {event:'profile_completed',seq:3,profile_id:profile.id,coverage},
 {event:'scan_completed',seq:4,coverage}
];
for (const event of events) console.log(JSON.stringify({...common,...event}));
"#;
        let script = script
            .replace(
                "INCOMPLETE",
                &serde_json::to_string(&temp.path().join("incomplete"))?,
            )
            .replace("EXECUTIONS", &serde_json::to_string(&executions)?)
            .replace("TYPED_SAVED", &serde_json::to_string(&typed_saved)?)
            .replace("RETRY", &serde_json::to_string(&retry)?);
        std::fs::write(&worker, script)?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: "node".into(),
            leading_args: vec![worker.clone().into_os_string()],
            display: "typed checkpoint fixture".into(),
            artifact_path: worker,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        Ok(move |stage: &str| {
            let id = format!("unit:{stage}");
            AnalysisWorkItem {
                read_witness: None,
                key_parts: BTreeMap::new(),
                unit_id: id.clone(),
                request: Some(json!({
                    "contract_version":"depgraph-analysis-unit-v2","unit_id":"unit","unit_root":".",
                    "stage":stage,"source_paths":[],"context_paths":[],"auxiliary_paths":[],
                    "chunk_id":stage,"chunk_index":0,"chunk_count":1,"context_fingerprint":"context"
                })),
                spec: spec.clone(),
                checkpoint_key: Some(UnitCheckpointKey {
                    unit_id: id,
                    input_digest: "input".into(),
                    execution_digest: "worker".into(),
                    root_digest: "root".into(),
                    reference_digest: None,
                    lockfile_digest: None,
                    declaration_digest: None,
                }),
            }
        })
    }

    #[tokio::test]
    async fn verified_difference_invalidates_a_no_longer_complete_typed_result() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let work = typed_fixture(&temp)?;
        let mut store = Store::open(temp.path().join("store.sqlite"))?;
        let mut observed = Vec::new();
        for (verify_checkpoints, expected) in [
            (false, "stored-complete"),
            (true, "verified-differs"),
            (false, "not-stored:stage-incomplete"),
        ] {
            if verify_checkpoints {
                std::fs::write(temp.path().join("incomplete"), "1")?;
            }
            let progress = execute_analysis_units_with_clock(
                &mut store,
                &AnalysisExecutionContext {
                    root: &root,
                    scan_id: "verify-typed",
                    config: &Config::default(),
                    cache_mode: ScanCacheMode::Enabled,
                    cancellation: &CancellationToken::new(),
                    tool_fingerprints: &ToolFingerprintMemo::default(),
                },
                vec![work("typed")],
                &MonotonicAnalysisClock,
                |_, _, output| {
                    let profile = output
                        .events
                        .named("profile_declared")
                        .next()
                        .context("profile")?;
                    observed
                        .push(profile["profile"]["properties"]["go_typed_stage_complete"].clone());
                    Ok(output.error.is_none())
                },
                |_, _| true,
                ExecutionOptions {
                    verify_checkpoints,
                    ..Default::default()
                },
            )
            .await?;
            let unit = &progress.units[0];
            assert_eq!(unit.status, "completed");
            assert_eq!(unit.diagnosis.as_ref().unwrap().checkpoint, expected);
            assert!(!unit.reused);
        }
        assert_eq!(observed, ["true", "false", "false"]);
        Ok(())
    }

    #[tokio::test]
    async fn typed_results_are_durable_before_ssa_and_survive_failed_semantics() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let typed_saved = temp.path().join("typed-saved");
        let retry = temp.path().join("retry");
        let executions = temp.path().join("executions");
        let item = typed_fixture(&temp)?;
        let work = || {
            ["syntax", "typed", "semantic"]
                .into_iter()
                .map(&item)
                .collect()
        };
        let consume = |_: &mut Store, id: &str, output: WorkerOutput| {
            if id == "unit:typed" && output.error.is_none() {
                std::fs::write(&typed_saved, "saved")?;
            }
            Ok(output.error.is_none())
        };
        let store_path = temp.path().join("store.sqlite");
        let config = Config::default();
        let cancellation = CancellationToken::new();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "typed-failure",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let mut store = Store::open(&store_path)?;
        let first =
            execute_analysis_units(&mut store, &context, work(), consume, |_, _| true).await?;
        assert_eq!(
            first
                .units
                .iter()
                .map(|unit| unit.status.as_str())
                .collect::<Vec<_>>(),
            ["completed", "completed", "failed"]
        );
        assert_eq!(
            std::fs::read_to_string(&executions)?,
            "syntax\ntyped\nsemantic\n"
        );
        drop(store);
        std::fs::write(&retry, "retry")?;
        std::fs::remove_file(&typed_saved)?;
        let mut store = Store::open(&store_path)?;
        let resumed =
            execute_analysis_units(&mut store, &context, work(), consume, |_, _| true).await?;
        assert!(resumed.units.iter().all(|unit| unit.status == "completed"));
        assert_eq!(
            resumed
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [true, true, false]
        );
        assert_eq!(
            std::fs::read_to_string(&executions)?,
            "syntax\ntyped\nsemantic\nsemantic\n"
        );
        // A replayed stream the Store rejects is reported as not reused.
        drop(store);
        let mut store = Store::open(&store_path)?;
        let rejecting = |store: &mut Store, id: &str, output: WorkerOutput| {
            if id == "unit:syntax" {
                return Ok(false);
            }
            consume(store, id, output)
        };
        let rejected =
            execute_analysis_units(&mut store, &context, work(), rejecting, |_, _| true).await?;
        let syntax = &rejected.units[0];
        assert_eq!((syntax.status.as_str(), syntax.reused), ("failed", false));
        assert_eq!(
            syntax
                .diagnosis
                .as_ref()
                .map(|diagnosis| diagnosis.checkpoint.as_str()),
            Some("not-stored:ingestion-failed")
        );
        Ok(())
    }

    /// Runs `units`, given as unit and stage, with a worker that logs its start
    /// and its end. The worker of the unit `slow` ends once `expected` other
    /// units have ended; with `cancel_when_ready` the scan is cancelled once
    /// one more worker has started, which takes the slot of the last of them.
    /// Returns the ingested units and whether their worker succeeded, and the log.
    async fn run_behind_a_slow_unit(
        units: &[(&str, &str)],
        expected: usize,
        cancellation: &CancellationToken,
        cancel_when_ready: bool,
    ) -> Result<(AnalysisExecutionProgress, Vec<(String, bool)>, Vec<String>)> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let log = temp.path().join("log");
        std::fs::write(&log, "")?;
        let worker = temp.path().join("worker.mjs");
        let script = r#"
import fs from 'node:fs';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const request = JSON.parse(fs.readFileSync(arg('--analysis-unit'), 'utf8'));
const name = request.unit_id + ':' + request.stage;
const count = prefix => fs.readFileSync(LOG, 'utf8').split('\n').filter(line => line.startsWith(prefix)).length;
const ready = () => count('end ') >= EXPECTED && (!CANCEL || count('start ') >= EXPECTED + 2);
fs.appendFileSync(LOG, 'start ' + name + '\n');
if (request.unit_id === 'slow') {
  const deadline = Date.now() + 20000;
  while (!ready() && Date.now() < deadline) await new Promise(done => setTimeout(done, 5));
  if (CANCEL) { fs.appendFileSync(LOG, 'ready\n'); await new Promise(done => setTimeout(done, 20000)); }
}
const common = { protocol_version:'1.0', scan_id:arg('--scan-id'), adapter:'go', adapter_version:'0.1.0' };
const coverage = { profiles:1, files_discovered:0, files_analyzed:0, files_skipped:0, dependency_sites:0, resolved:0, candidates:0, external:0, unresolved:0, unsupported_syntax:0, project_code_executed:false, completeness:['syntax-complete'], reasons:[] };
const profile = { id:'go:'+name, language:'go', features:[], environment:{}, properties:{ analysis_unit_contract:request.contract_version, analysis_unit_id:request.unit_id, analysis_unit_root:request.unit_root, analysis_stage:request.stage } };
const events = [
  { event:'scan_started', seq:1, root:arg('--root'), project_code_executed:false, safe_mode:true },
  { event:'profile_declared', seq:2, profile },
  { event:'profile_completed', seq:3, profile_id:profile.id, coverage },
  { event:'scan_completed', seq:4, coverage },
];
fs.appendFileSync(LOG, 'end ' + name + '\n');
console.log(events.map(event => JSON.stringify({...common, ...event})).join('\n'));
"#;
        let script = script
            .replace("LOG", &serde_json::to_string(&log)?)
            .replace("EXPECTED", &expected.to_string())
            .replace("CANCEL", &cancel_when_ready.to_string());
        std::fs::write(&worker, script)?;
        let work = units.iter().map(|(unit, stage)| AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: format!("{unit}:{stage}"),
            request: Some(json!({
                "contract_version":"depgraph-analysis-unit-v1",
                "unit_id":unit,
                "unit_root":".",
                "stage":stage,
                "source_paths":[]
            })),
            checkpoint_key: None,
            spec: WorkerSpec {
                adapter: AdapterKind::Go,
                program: "node".into(),
                leading_args: vec![worker.clone().into_os_string()],
                display: "look-ahead fixture".into(),
                artifact_path: worker.clone(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            },
        });
        let config = Config::default();
        assert_eq!(config.scan.max_concurrent_units, 2);
        let mut store = Store::open(temp.path().join("store.sqlite"))?;
        let mut ingested = Vec::new();
        let read_log = || std::fs::read_to_string(&log).unwrap_or_default();
        let tool_fingerprints = ToolFingerprintMemo::default();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "look-ahead",
            config: &config,
            cache_mode: ScanCacheMode::Disabled,
            cancellation,
            tool_fingerprints: &tool_fingerprints,
        };
        let run = execute_analysis_units(
            &mut store,
            &context,
            work.collect(),
            |_, id, output| {
                let succeeded = output.error.is_none();
                ingested.push((id.to_owned(), succeeded));
                Ok(succeeded)
            },
            |_, _| true,
        );
        let cancel = async {
            if !cancel_when_ready {
                return;
            }
            while !read_log().contains("ready") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cancellation.cancel();
        };
        let progress = async {
            tokio::pin!(run);
            tokio::select! {
                // The worker may never be ready.
                progress = &mut run => progress,
                () = cancel => run.await,
            }
        };
        let progress = progress.await;
        let log = read_log().lines().map(str::to_owned).collect();
        Ok((progress?, ingested, log))
    }

    #[tokio::test]
    async fn units_behind_a_slow_one_run_first_and_are_ingested_in_plan_order() -> Result<()> {
        let units = [
            ("slow", "syntax"),
            ("a", "syntax"),
            ("b", "syntax"),
            ("c", "syntax"),
            ("a", "typed"),
            ("a", "semantic"),
        ];
        // Only SSA waits until the Store has taken the slow unit.
        let (progress, ingested, log) =
            run_behind_a_slow_unit(&units, 4, &CancellationToken::new(), false).await?;
        assert!(progress.units.iter().all(|unit| unit.status == "completed"));
        assert_eq!(
            ingested,
            units.map(|(unit, stage)| (format!("{unit}:{stage}"), true))
        );
        let position = |line: &str| log.iter().position(|logged| logged == line).unwrap();
        assert!(position("end a:typed") < position("end slow:syntax"));
        assert!(position("end slow:syntax") < position("start a:semantic"));
        assert!(position("end a:syntax") < position("start a:typed"));
        let mut running = 0_i32;
        for line in &log {
            running += if line.starts_with("start ") { 1 } else { -1 };
            assert!(running <= 2, "{log:?}");
        }
        Ok(())
    }

    /// Runs two units that return 200 nodes each. The worker of the first writes
    /// them and ends once `when_stored` says so, which happens after the Store has
    /// some of them. Returns what `consume` got: the unit, the number of its
    /// events, and whether rows of it were stored ahead.
    async fn run_ahead_of_a_large_result(
        cancellation: &CancellationToken,
        cancel_when_stored: bool,
    ) -> Result<(AnalysisExecutionProgress, Vec<(String, usize, bool)>)> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let worker = temp.path().join("worker.mjs");
        let stored = temp.path().join("stored");
        let script = r#"
import fs from 'node:fs';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const unit = JSON.parse(fs.readFileSync(arg('--analysis-unit'), 'utf8')).unit_id;
const common = { protocol_version:'1.0', scan_id:arg('--scan-id'), adapter:'go', adapter_version:'0.1.0' };
const coverage = { profiles:1, files_discovered:0, files_analyzed:0, files_skipped:0, dependency_sites:0, resolved:0, candidates:0, external:0, unresolved:0, unsupported_syntax:0, project_code_executed:false, completeness:['syntax-complete'], reasons:[] };
const profile = { id:'go:'+unit, language:'go', features:[], environment:{}, properties:{ analysis_unit_contract:'depgraph-analysis-unit-v1', analysis_unit_id:unit, analysis_unit_root:'.', analysis_stage:'syntax' } };
const nodes = Array.from({ length:200 }, (_, number) => ({ event:'node_upsert', node:{ id:`${unit}:${number}`, kind:'symbol', locator:`${unit}#${number}`, display_name:'n', properties:{ text:'x'.repeat(8000) } } }));
let seq = 0;
const write = events => new Promise(done => process.stdout.write(events.map(event => JSON.stringify({ ...common, ...event, seq:++seq }) + '\n').join(''), done));
await write([{ event:'scan_started', root:arg('--root'), project_code_executed:false, safe_mode:true }, { event:'profile_declared', profile }, ...nodes]);
const deadline = Date.now() + 20000;
while (unit === 'first' && !fs.existsSync(STORED)) {
  if (Date.now() > deadline) process.exit(1);
  await new Promise(done => setTimeout(done, 5));
}
await write([{ event:'profile_completed', profile_id:profile.id, coverage }, { event:'scan_completed', coverage }]);
"#;
        let script = script.replace("STORED", &serde_json::to_string(&stored)?);
        std::fs::write(&worker, script)?;
        let work = ["first", "second"].map(|unit| AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: unit.into(),
            request: Some(json!({
                "contract_version":"depgraph-analysis-unit-v1","unit_id":unit,
                "unit_root":".","stage":"syntax","source_paths":[]
            })),
            checkpoint_key: None,
            spec: WorkerSpec {
                adapter: AdapterKind::Go,
                program: "node".into(),
                leading_args: vec![worker.clone().into_os_string()],
                display: "read-ahead fixture".into(),
                artifact_path: worker.clone(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            },
        });
        let config = Config::default();
        let mut store = Store::open(temp.path().join("store.sqlite"))?;
        store.start_scan("read-ahead", &root, false)?;
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "read-ahead",
            config: &config,
            cache_mode: ScanCacheMode::Disabled,
            cancellation,
            tool_fingerprints: &ToolFingerprintMemo::default(),
        };
        let results_ahead = ResultsAhead::default();
        let mut taken = Vec::new();
        let run = execute_analysis_units_with_known(
            &mut store,
            &context,
            work.into(),
            |store, unit_id, output, _| {
                let output = output.read(&context);
                let is_ahead = results_ahead.take_of(store, &output)?.is_some();
                assert_eq!(store.has_rows_ahead(), is_ahead);
                store.discard_rows_ahead()?;
                taken.push((unit_id.to_owned(), output.events.len(), is_ahead));
                Ok(output.error.is_none())
            },
            |_, _| true,
            None,
            Some(&results_ahead),
        );
        // This only goes on while the executor waits.
        let when_stored = async {
            while results_ahead.stored_events() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if cancel_when_stored {
                cancellation.cancel();
                return Ok(());
            }
            std::fs::write(&stored, "")
        };
        let (progress, written) = tokio::join!(run, when_stored);
        written?;
        Ok((progress?, taken))
    }

    #[tokio::test]
    async fn the_next_result_is_stored_while_its_worker_writes() -> Result<()> {
        let (progress, taken) =
            run_ahead_of_a_large_result(&CancellationToken::new(), false).await?;
        assert!(progress.units.iter().all(|unit| unit.status == "completed"));
        assert_eq!(taken.len(), 2);
        assert_eq!(taken[0], ("first".into(), 204, true));
        // The second may be complete before its turn.
        assert_eq!((taken[1].0.as_str(), taken[1].1), ("second", 204));
        Ok(())
    }

    #[tokio::test]
    async fn a_scan_is_cancelled_while_it_stores_ahead() -> Result<()> {
        let started = Instant::now();
        let (progress, taken) =
            run_ahead_of_a_large_result(&CancellationToken::new(), true).await?;
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(progress.stop_reason.as_deref(), Some("cancelled"));
        assert!(progress.units.iter().all(|unit| unit.status == "cancelled"));
        // The part that arrived is taken as an ordinary result.
        let (unit, events, is_ahead) = &taken[0];
        assert!(unit == "first" && *events > 64 && !is_ahead);
        Ok(())
    }

    #[tokio::test]
    async fn results_behind_a_unit_that_never_started_are_ingested_when_cancelled() -> Result<()> {
        let units = [
            ("slow", "typed"),
            ("slow", "semantic"),
            ("a", "syntax"),
            ("b", "syntax"),
            ("c", "syntax"),
        ];
        let cancellation = CancellationToken::new();
        let (progress, ingested, log) =
            run_behind_a_slow_unit(&units, 2, &cancellation, true).await?;
        assert_eq!(progress.stop_reason.as_deref(), Some("cancelled"));
        assert!(progress.units.iter().all(|unit| unit.status == "cancelled"));
        let ids = ingested.iter().map(|(id, _)| id.as_str());
        assert!(ids.eq(["slow:typed", "a:syntax", "b:syntax", "c:syntax"]));
        assert!(!ingested[0].1 && ingested[1].1 && ingested[2].1);
        assert!(!log.contains(&"start slow:semantic".to_owned()));
        Ok(())
    }

    /// A worker that takes further requests runs the Web units of a stage one
    /// after another. A unit that fails there runs again in a worker of its own. One
    /// that violates the security policy, returns another unit, changes its inventory or returns too much does
    /// not, also when its worker fails as well. No worker outlives the scan.
    #[tokio::test]
    async fn web_units_share_a_worker_that_ends_with_the_scan() -> Result<()> {
        use crate::worker::WorkerFailureKind;

        const MOST_BYTES: usize = 64 * 1024;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let log = temp.path().join("log");
        let worker = temp.path().join("worker.mjs");
        let script = r#"
import fs from 'node:fs';
import readline from 'node:readline';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const TYPESCRIPT = { typescript_analysis_mode:'semantic-definition-graph', typescript_project_model_status:'ready', typescript_typechecker_status:'definition-graph-emitted', typescript_definition_graph_status:'ready', typescript_semantic_graph_emission:'definition-graph-v1', typescript_semantic_node_count:'0', typescript_semantic_relation_count:'0', typescript_semantic_issue_count:'0', typescript_release_gate:'release-gate-pending' };
// The last unit of a stage has no other after it, so its new worker is not asked to stay.
const finished = process.env.DEPGRAPH_ANALYSIS_UNIT_REQUESTS === 'stdin' ? '{"analysis_unit_finished":true}\n' : '';
let earlier = 0;
const run = async (file, inventory) => {
  const request = JSON.parse(fs.readFileSync(file, 'utf8'));
  const name = request.unit_id;
  fs.appendFileSync(LOG, `${process.pid} ${name}\n`);
  if (name === 'fails-later' && earlier > 0) process.exit(1);
  const fails = earlier > 0 && ['strays-later', 'floods-later', 'tampers-later'].includes(name);
  if (fails && name === 'tampers-later') {
    fs.chmodSync(inventory, 0o600);
    fs.appendFileSync(inventory, ' ');
  }
  const common = { protocol_version:'1.0', scan_id:arg('--scan-id'), adapter:'web', adapter_version:'0.1.0' };
  const coverage = { profiles:1, files_discovered:0, files_analyzed:0, files_skipped:0, dependency_sites:0, resolved:0, candidates:0, external:0, unresolved:0, unsupported_syntax:0, project_code_executed:false, completeness:['syntax-complete'], reasons:[] };
  const profile = { id:'web:'+name, language:'web', features:[], environment:{}, properties:{ analysis_unit_contract:request.contract_version, analysis_unit_id:name === 'strays-later' && earlier > 0 ? 'a' : name, analysis_unit_root:request.unit_root, analysis_stage:request.stage, ...TYPESCRIPT } };
  const events = [
    { event:'scan_started', seq:1, root:arg('--root'), project_code_executed:name === 'violates-later' && earlier > 0, safe_mode:true },
    { event:'profile_declared', seq:2, profile },
    { event:'profile_completed', seq:3, profile_id:profile.id, coverage },
    { event:'scan_completed', seq:4, coverage },
  ];
  const flood = name === 'floods-later' ? ' '.repeat(MOST_BYTES) : '';
  process.stdout.write(events.map(event => JSON.stringify({...common, ...event}) + '\n').join('') + (fails ? flood : finished));
  process.stderr.write(`log of ${name}\n` + (fails ? '' : finished));
  // What a pipe has not taken yet is lost when the process exits.
  if (fails) for (const stream of [process.stdout, process.stderr]) await new Promise(written => stream.write('', written));
  if (fails) process.exit(1);
  earlier += 1;
};
await run(arg('--analysis-unit'), arg('--inventory-file'));
for await (const line of readline.createInterface({ input: process.stdin })) {
  const next = JSON.parse(line);
  await run(next.analysis_unit, next.inventory_file);
}
"#;
        std::fs::write(
            &worker,
            script
                .replace("LOG", &serde_json::to_string(&log)?)
                .replace("MOST_BYTES", &MOST_BYTES.to_string()),
        )?;
        let units = [
            "a",
            "b",
            "fails-later",
            "violates-later",
            "c",
            "strays-later",
            "d",
            "floods-later",
            "e",
            "tampers-later",
            "f",
            "semantic",
        ];
        let work = units.map(|unit| AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: unit.to_owned(),
            request: Some(json!({
                "contract_version":"depgraph-analysis-unit-v1",
                "unit_id":unit,
                "unit_root":".",
                "stage":if unit == "semantic" { unit } else { "syntax" },
                "source_paths":[]
            })),
            checkpoint_key: None,
            spec: WorkerSpec {
                adapter: AdapterKind::Web,
                program: "node".into(),
                leading_args: vec![worker.clone().into_os_string()],
                display: "kept worker fixture".into(),
                artifact_path: worker.clone(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            },
        });
        let mut config = Config::default();
        config.scan.max_concurrent_units = 1;
        config.scan.max_protocol_bytes = MOST_BYTES;
        let mut store = Store::open(temp.path().join("store.sqlite"))?;
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "kept-worker",
            config: &config,
            cache_mode: ScanCacheMode::Disabled,
            cancellation: &CancellationToken::new(),
            tool_fingerprints: &ToolFingerprintMemo::default(),
        };
        let mut outputs = Vec::new();
        execute_analysis_units(
            &mut store,
            &context,
            work.into(),
            |_, unit, output| {
                outputs.push((
                    unit.to_owned(),
                    output.failure_kind,
                    output.security_violation,
                    output.stderr.clone(),
                ));
                Ok(output.error.is_none())
            },
            |_, _| true,
        )
        .await?;
        let expected = units.map(|unit| {
            let failure = match unit {
                "violates-later" | "strays-later" | "tampers-later" => {
                    Some(WorkerFailureKind::MalformedProtocol)
                }
                "floods-later" => Some(WorkerFailureKind::OutputLimit),
                _ => None,
            };
            let violates = failure == Some(WorkerFailureKind::MalformedProtocol);
            (
                unit.to_owned(),
                failure,
                violates,
                format!("log of {unit}\n"),
            )
        });
        assert_eq!(outputs, expected);
        let recorded = std::fs::read_to_string(&log)?;
        let runs = (recorded.lines())
            .map(|line| {
                line.split_once(' ')
                    .context("a run has a process and a unit")
            })
            .collect::<Result<Vec<_>>>()?;
        let ran = runs.iter().map(|(_, unit)| *unit).collect::<Vec<_>>();
        assert_eq!(
            ran,
            [
                "a",
                "b",
                "fails-later",
                "fails-later",
                "violates-later",
                "c",
                "strays-later",
                "d",
                "floods-later",
                "e",
                "tampers-later",
                "f",
                "semantic"
            ]
        );
        let processes = runs.iter().map(|(process, _)| *process).collect::<Vec<_>>();
        assert_eq!(processes[..3], [processes[0]; 3]);
        for start in [3, 5, 7, 9] {
            assert_eq!(processes[start], processes[start + 1]);
        }
        assert_eq!(BTreeSet::from_iter(&processes).len(), 7);
        #[cfg(unix)]
        for process in processes {
            let process = process.parse::<i32>()?;
            let deadline = Instant::now() + Duration::from_secs(10);
            // The process stays known until it is reaped.
            while unsafe { libc::kill(process, 0) } == 0 {
                assert!(
                    Instant::now() < deadline,
                    "worker {process} outlived its scan"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn web_units_share_one_cache_directory_that_ends_with_the_scan() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let caches = temp.path().join("caches");
        let worker = temp.path().join("worker.mjs");
        // The directory is all this test needs, so the units may fail.
        let script = r#"
import fs from 'node:fs';
const cache = process.env.DEPGRAPH_WEB_SCAN_CACHE;
fs.appendFileSync(CACHES, (fs.statSync(cache).isDirectory() ? cache : 'missing') + '\n');
"#;
        std::fs::write(
            &worker,
            script.replace("CACHES", &serde_json::to_string(&caches)?),
        )?;
        let work = ["a", "b"].map(|unit| AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: unit.to_owned(),
            request: Some(json!({
                "contract_version":"depgraph-analysis-unit-v1",
                "unit_id":unit,
                "unit_root":".",
                "stage":"syntax",
                "source_paths":[]
            })),
            checkpoint_key: None,
            spec: WorkerSpec {
                adapter: AdapterKind::Web,
                program: "node".into(),
                leading_args: vec![worker.clone().into_os_string()],
                display: "scan cache fixture".into(),
                artifact_path: worker.clone(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            },
        });
        let mut store = Store::open(temp.path().join("store.sqlite"))?;
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "web-scan-cache",
            config: &Config::default(),
            cache_mode: ScanCacheMode::Disabled,
            cancellation: &CancellationToken::new(),
            tool_fingerprints: &ToolFingerprintMemo::default(),
        };
        execute_analysis_units(
            &mut store,
            &context,
            work.into(),
            |_, _, output| Ok(output.error.is_none()),
            |_, _| true,
        )
        .await?;
        let recorded = std::fs::read_to_string(&caches)?;
        let directories = recorded.lines().collect::<Vec<_>>();
        assert_eq!(directories.len(), 2, "{recorded}");
        assert_eq!(directories[0], directories[1]);
        let directory = Path::new(directories[0]);
        assert!(directory.starts_with(temp.path().canonicalize()?.join(".depgraph")));
        assert!(!directory.starts_with(&root));
        assert!(!directory.exists());
        Ok(())
    }

    /// Package-bounded units share one scan-scoped build cache outside the
    /// scan root that disappears with the scan, and a semantic checkpoint is
    /// reused only while the typed stage reports the same reference
    /// fingerprint: a changed in-repository closure re-runs SSA even when the
    /// semantic unit's own static key did not move.
    #[tokio::test]
    async fn package_semantic_checkpoints_bind_the_typed_reference_fingerprint() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let worker = temp.path().join("worker.mjs");
        let fingerprint = temp.path().join("fingerprint");
        let executions = temp.path().join("executions");
        let caches = temp.path().join("caches");
        std::fs::write(&fingerprint, "sha256:closure-a")?;
        let script = r#"
import fs from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const request = JSON.parse(fs.readFileSync(arg('--analysis-unit'), 'utf8'));
fs.appendFileSync(EXECUTIONS, request.stage + '\n');
const cache = process.env.DEPGRAPH_GO_BUILD_CACHE ?? '';
if (!path.isAbsolute(cache) || !fs.statSync(cache).isDirectory() || cache.startsWith(arg('--root'))) {
  console.error('missing or misplaced build cache: ' + cache); process.exit(2);
}
fs.appendFileSync(CACHES, cache + '\n');
const common = { protocol_version:'1.0',scan_id:arg('--scan-id'),adapter:'go',adapter_version:'0.1.0' };
const completeness = request.stage === 'semantic' ? ['syntax-complete','semantic-complete'] : ['syntax-complete'];
const coverage = { profiles:1,files_discovered:0,files_analyzed:0,files_skipped:0,dependency_sites:0,resolved:0,candidates:0,external:0,unresolved:0,unsupported_syntax:0,project_code_executed:false,completeness,reasons:[] };
const properties = { analysis_unit_contract:request.contract_version,analysis_unit_id:request.unit_id,analysis_unit_root:request.unit_root,analysis_stage:request.stage,analysis_chunk_id:request.chunk_id,analysis_chunk_index:'0',analysis_chunk_count:'1',analysis_context_fingerprint:request.context_fingerprint,analysis_loader_scope:'applied',go_reference_fingerprint:fs.readFileSync(FINGERPRINT,'utf8'),go_typed_stage_complete:'true' };
const profile = { id:'go:'+request.stage,language:'go',features:[],environment:{},properties };
const events = [
 {event:'scan_started',seq:1,root:arg('--root'),project_code_executed:false,safe_mode:true},
 {event:'profile_declared',seq:2,profile},
 {event:'profile_completed',seq:3,profile_id:profile.id,coverage},
 {event:'scan_completed',seq:4,coverage}
];
for (const event of events) console.log(JSON.stringify({...common,...event}));
"#;
        let script = script
            .replace("EXECUTIONS", &serde_json::to_string(&executions)?)
            .replace("FINGERPRINT", &serde_json::to_string(&fingerprint)?)
            .replace("CACHES", &serde_json::to_string(&caches)?);
        std::fs::write(&worker, script)?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: "node".into(),
            leading_args: vec![worker.clone().into_os_string()],
            display: "package loader fixture".into(),
            artifact_path: worker,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let work = |typed_input: &str| {
            ["typed", "semantic"].into_iter().map(|stage| {
            let id = format!("unit:{stage}");
            let input = if stage == "typed" { typed_input.to_owned() } else { "semantic-input".to_owned() };
            AnalysisWorkItem {
                read_witness: None,
                key_parts: BTreeMap::new(),
                unit_id: id.clone(),
                request: Some(json!({"contract_version":"depgraph-analysis-unit-v2","unit_id":"unit","unit_root":".","stage":stage,"source_paths":["app/a.go"],"context_paths":["app/a.go"],"auxiliary_paths":[],"chunk_id":stage,"chunk_index":0,"chunk_count":1,"context_fingerprint":input,
                    "split":{"split_plan_id":"plan","execution_unit_id":format!("{stage}-app"),"split_kind":"package","loader":{"kind":"package","paths":["app/a.go"],"package_roots":["app"],"reference_depth":"declarations","reference_paths":[],"input_split":false}}})),
                spec: spec.clone(),
                checkpoint_key: Some(UnitCheckpointKey { unit_id:id,input_digest:input,execution_digest:"worker".into(),root_digest:"root".into(),reference_digest:None,lockfile_digest:None,declaration_digest:None }),
            }
        }).collect::<Vec<_>>()
        };
        let consume = |_: &mut Store, _: &str, output: WorkerOutput| Ok(output.error.is_none());
        // The production validator admits a source-batch checkpoint write or
        // reuse only while the key's static input digest is the request's
        // context fingerprint; the reference binding must not disturb it.
        let validate = |item: &AnalysisWorkItem, _: AnalysisInputValidation| {
            item.request
                .as_ref()
                .and_then(|request| request["context_fingerprint"].as_str())
                == item
                    .checkpoint_key
                    .as_ref()
                    .map(|key| key.input_digest.as_str())
        };
        let store_path = temp.path().join("store.sqlite");
        let config = Config::default();
        let cancellation = CancellationToken::new();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "package-binding",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let mut store = Store::open(&store_path)?;
        let first =
            execute_analysis_units(&mut store, &context, work("typed-a"), consume, validate)
                .await?;
        assert!(
            first.units.iter().all(|unit| unit.status == "completed"),
            "{first:?}"
        );
        assert_eq!(
            first.units[0]
                .loader
                .get("go_reference_fingerprint")
                .map(String::as_str),
            Some("sha256:closure-a")
        );
        let recorded = std::fs::read_to_string(&caches)?;
        let cache_dirs = recorded.lines().collect::<BTreeSet<_>>();
        assert_eq!(
            cache_dirs.len(),
            1,
            "one shared build cache per scan: {recorded}"
        );
        let cache_dir = Path::new(cache_dirs.iter().next().unwrap());
        assert!(cache_dir.starts_with(temp.path().canonicalize()?.join(".depgraph")));
        assert!(
            !cache_dir.exists(),
            "the scan-scoped build cache is removed with the scan"
        );

        // Same module context and same reported closure: both stages replay.
        let same = execute_analysis_units(&mut store, &context, work("typed-a"), consume, validate)
            .await?;
        assert_eq!(
            same.units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [true, true]
        );
        assert_eq!(std::fs::read_to_string(&executions)?, "typed\nsemantic\n");

        // The typed stage re-runs and reports a different in-repository closure;
        // the semantic checkpoint keyed on the old closure must not be reused.
        std::fs::write(&fingerprint, "sha256:closure-b")?;
        let changed =
            execute_analysis_units(&mut store, &context, work("typed-b"), consume, validate)
                .await?;
        assert_eq!(
            changed
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [false, false]
        );
        assert_eq!(
            std::fs::read_to_string(&executions)?,
            "typed\nsemantic\ntyped\nsemantic\n"
        );
        // Restoring the previous closure content brings the old semantic
        // checkpoint back without re-running SSA.
        std::fs::write(&fingerprint, "sha256:closure-a")?;
        let restored =
            execute_analysis_units(&mut store, &context, work("typed-a"), consume, validate)
                .await?;
        assert_eq!(
            restored
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [true, true]
        );

        // A re-split that keeps the typed unit and only re-runs semantic work
        // has no typed item in the replacement executor. The retained
        // fingerprint still binds the checkpoint; an empty or missing
        // fingerprint must not.
        let semantic_only = || vec![work("typed-a").remove(1)];
        let retained = |fingerprint: Option<&str>| {
            vec![TypedReferenceFingerprint {
                unit_id: "unit".into(),
                package_roots: ["app".into()].into_iter().collect(),
                fingerprint: fingerprint.map(str::to_owned),
            }]
        };
        let rebound = execute_analysis_units_with_retained_typed(
            &mut store,
            &context,
            semantic_only(),
            consume,
            validate,
            &retained(Some("sha256:closure-a")),
        )
        .await?;
        assert_eq!(
            rebound
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [true]
        );
        let unbound = execute_analysis_units_with_retained_typed(
            &mut store,
            &context,
            semantic_only(),
            consume,
            validate,
            &[],
        )
        .await?;
        assert_eq!(
            unbound
                .units
                .iter()
                .map(|unit| (unit.status.as_str(), unit.reused))
                .collect::<Vec<_>>(),
            [("completed", false)]
        );
        let mismatched = execute_analysis_units_with_retained_typed(
            &mut store,
            &context,
            semantic_only(),
            consume,
            validate,
            &retained(Some("sha256:closure-other")),
        )
        .await?;
        assert_eq!(
            mismatched
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [false]
        );
        Ok(())
    }

    #[tokio::test]
    async fn retries_failed_units_and_reuses_only_valid_completed_results() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let worker = temp.path().join("worker.mjs");
        let ready = temp.path().join("ready");
        let executions = temp.path().join("executions");
        let script = r#"
import fs from 'node:fs';
const args = process.argv.slice(2);
const arg = key => args[args.indexOf(key) + 1];
const request = JSON.parse(fs.readFileSync(arg('--analysis-unit'), 'utf8'));
fs.appendFileSync(EXECUTIONS, request.unit_id + '\n');
if (request.unit_id === 'first') await new Promise(resolve => setTimeout(resolve, 150));
if (request.unit_id === 'second' && !fs.existsSync(READY)) process.exit(1);
const common = { protocol_version:'1.0', scan_id:arg('--scan-id'), adapter:'go', adapter_version:'0.1.0' };
const coverage = { profiles:1,files_discovered:0,files_analyzed:0,files_skipped:0,dependency_sites:0,resolved:0,candidates:0,external:0,unresolved:0,unsupported_syntax:0,project_code_executed:false,completeness:['syntax-complete'],reasons:[] };
const events = [
 {event:'scan_started', seq:1, root:arg('--root'), project_code_executed:false, safe_mode:true},
 {event:'profile_declared', seq:2, profile:{id:'go:'+request.unit_id,language:'go',features:[],environment:{},properties:{analysis_unit_contract:request.contract_version,analysis_unit_id:request.unit_id,analysis_unit_root:request.unit_root,analysis_stage:request.stage}}},
 {event:'profile_completed', seq:3, profile_id:'go:'+request.unit_id,coverage},
 {event:'scan_completed', seq:4,coverage}
];
for (const event of events) console.log(JSON.stringify({...common,...event}));
"#;
        let script = script
            .replace("EXECUTIONS", &serde_json::to_string(&executions)?)
            .replace("READY", &serde_json::to_string(&ready)?);
        std::fs::write(&worker, script)?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: "node".into(),
            leading_args: vec![worker.clone().into_os_string()],
            display: "test worker".into(),
            artifact_path: worker,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let work = |changed: bool| {
            ["first", "second"]
                .into_iter()
                .map(|id| AnalysisWorkItem {
                    read_witness: None,
                    key_parts: BTreeMap::new(),
                    unit_id: id.into(),
                    request: Some(json!({"contract_version":"depgraph-analysis-unit-v1","unit_id":id,"unit_root":".","source_paths":[],"stage":"syntax"})),
                    spec: spec.clone(),
                    checkpoint_key: Some(UnitCheckpointKey {
                        unit_id: id.into(),
                        input_digest: if changed { "changed" } else { "input" }.into(),
                        execution_digest: "worker".into(),
                        root_digest: "root".into(),
                        reference_digest: None,
                        lockfile_digest: None,
                        declaration_digest: None,
                    }),
                })
                .collect()
        };
        let store_path = temp.path().join("store.sqlite");
        let mut store = Store::open(&store_path)?;
        let consumed = std::cell::RefCell::new(Vec::new());
        let consume = |_: &mut Store, id: &str, output: WorkerOutput| {
            consumed.borrow_mut().push(id.to_owned());
            Ok(output.error.is_none())
        };
        let config = Config::default();
        let cancellation = CancellationToken::new();
        let first = execute_analysis_units(
            &mut store,
            &AnalysisExecutionContext {
                root: &root,
                scan_id: "first-attempt",
                config: &config,
                cache_mode: ScanCacheMode::Enabled,
                cancellation: &cancellation,
                tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
            },
            work(false),
            consume,
            |_, _| true,
        )
        .await?;
        assert_eq!(
            first
                .units
                .iter()
                .map(|unit| unit.status.as_str())
                .collect::<Vec<_>>(),
            ["completed", "failed"]
        );
        drop(store);
        std::fs::write(&ready, "ready")?;
        let mut store = Store::open(&store_path)?;
        let resumed = execute_analysis_units(
            &mut store,
            &AnalysisExecutionContext {
                root: &root,
                scan_id: "resumed-attempt",
                config: &config,
                cache_mode: ScanCacheMode::Enabled,
                cancellation: &cancellation,
                tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
            },
            work(false),
            consume,
            |_, _| true,
        )
        .await?;
        assert!(resumed.units.iter().all(|unit| unit.status == "completed"));
        assert_eq!(
            resumed
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [true, false]
        );
        assert_eq!(std::fs::read_to_string(&executions)?.lines().count(), 3);
        let changed = execute_analysis_units(
            &mut store,
            &AnalysisExecutionContext {
                root: &root,
                scan_id: "changed-attempt",
                config: &config,
                cache_mode: ScanCacheMode::Enabled,
                cancellation: &cancellation,
                tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
            },
            work(true),
            consume,
            |_, _| true,
        )
        .await?;
        assert!(changed.units.iter().all(|unit| !unit.reused));
        assert_eq!(std::fs::read_to_string(&executions)?.lines().count(), 5);
        assert_eq!(
            *consumed.borrow(),
            ["first", "second", "first", "second", "first", "second"]
        );
        // A complete protocol stream may still fail cross-unit Store checks.
        // It must be executed again, while a neighboring accepted unit reuses.
        let rejected_work = || {
            let mut items: Vec<AnalysisWorkItem> = work(true);
            for item in &mut items {
                item.checkpoint_key.as_mut().unwrap().input_digest = "ingestion-rejected".into();
            }
            items
        };
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "ingestion-rejected",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let rejected = execute_analysis_units(
            &mut store,
            &context,
            rejected_work(),
            |_, id, output| Ok(id != "first" && output.error.is_none()),
            |_, _| true,
        )
        .await?;
        assert_eq!(rejected.units[0].status, "failed");
        let retried =
            execute_analysis_units(&mut store, &context, rejected_work(), consume, |_, _| true)
                .await?;
        assert_eq!(
            retried
                .units
                .iter()
                .map(|unit| unit.reused)
                .collect::<Vec<_>>(),
            [false, true]
        );
        assert_eq!(std::fs::read_to_string(&executions)?.lines().count(), 8);
        Ok(())
    }
}
