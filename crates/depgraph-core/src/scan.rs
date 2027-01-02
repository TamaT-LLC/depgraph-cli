use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result};
use depgraph_protocol::{GraphEventKind, JsonTape};
use depgraph_store::{
    AnalysisCoverageSummary, AnalysisUnitLedgerRecord, AnalysisUnitResult, CacheEventRecord,
    CacheLayer, CompletedScanSnapshot, CoverageRecord, DiagnosticRecord, GraphRecordIdentity,
    RepeatedSnapshot, ScanHealthProvenance, ScanOperationStagingIdentity, Store, ValidatedScan,
    ValidatedScanCacheHit,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(test)]
use tokio::task::{Id, JoinError, JoinSet};
use uuid::Uuid;

use crate::{
    analysis_canonical::SourceBatchAliases,
    analysis_checkpoint::{PruneGuard, StoredEvents, UnitCheckpointStore},
    analysis_execution::{
        AnalysisExecutionContext, AnalysisExecutionProgress, AnalysisInputValidation,
        AnalysisUnitProgress, AnalysisWorkItem, TypedReferenceFingerprint, execute_analysis_units,
        execute_analysis_units_with_known, execute_analysis_units_with_retained_typed,
        observe_analysis_replacement_units, observe_analysis_unit_slot, publish_progress,
        publish_unit_progress,
    },
    analysis_plan::{ANALYSIS_UNIT_WORKER_CONTRACT_VERSION, AnalysisPlan, plan_analysis_units},
    analysis_schedule::{prepare_analysis_schedule, validate_work_inputs},
    analysis_split::{
        AnalysisLoaderKind, AnalysisResplitOutcome, AnalysisResplitTrigger, AnalysisSplitPlan,
        AnalysisStage, resplit_execution_unit,
    },
    cache::{
        CacheRejection, ScanCachePlan, ScanCachePreparation, ToolFingerprintMemo, ToolOutputCheck,
        fingerprint_inventory_fresh, prepare_scan_cache_from_inventory, prepare_scan_cache_with,
        validate_scan_cache_hit_inputs,
    },
    cancellation::CancellationToken,
    config::{Config, ScanInputError, StoreConfig},
    health::{
        HEALTH_ANALYZER_VERSION, HEALTH_FINDING_CONTRACT_VERSION, health_policy_config_digest,
    },
    known_checkpoint::{CheckpointNotes, KnownCheckpoint, KnownCheckpoints, UnitOutput},
    policy::PolicyResult,
    policy_engine::{
        PolicyEvaluationPlan, evaluate_policy_cancellable, is_policy_evaluation_cancelled,
    },
    profile_selection::{
        DefaultProfileSelectionPlan, ProfileSelectionMode, validate_profile_selection_plan,
    },
    profile_selection_preview::plan_repository_profiles,
    profile_selection_rank::profile_selection_doctor_status,
    repeated_scan::{self, PythonResult, RepeatedScan, ScanInputs, StoredResults},
    repository_inventory::{
        InventoryFilter, SCAN_FILTER, build_repository_file_inventory, with_inventory_filter,
    },
    results_ahead::{EventsAhead, ResultsAhead},
    service_limits::MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
    worker::{
        AdapterKind, EncodedEvent, WorkerEvents, WorkerFailureKind, WorkerOutput, WorkerSpec,
        detect_adapters_from_paths, execute_python_worker, is_security_error, locate_workers,
        preflight_python_worker, probe_worker_version_with_cancellation_and_memo,
        repository::AdapterKind as RepositoryAdapter, resolve_safe_executable, worker_capabilities,
    },
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOutcome {
    pub scan_id: String,
    pub status: String,
    pub exit_code: u8,
    /// Bounded failure summary of a non-promoted terminal scan: the adapter
    /// failure details retained by the store, absent for completed scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub coverage: CoverageRecord,
    pub diagnostics: Vec<DiagnosticRecord>,
    pub cache_events: Vec<CacheEventRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance: Option<ScanPerformance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<AnalysisExecutionProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_coverage: Option<AnalysisCoverageSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPerformance {
    pub phases: Vec<ScanPhasePerformance>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPhasePerformance {
    pub phase: String,
    pub duration_ms: u64,
    pub items: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanCacheMode {
    Enabled,
    Disabled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScanPromotionMode {
    Immediate,
    Deferred,
}

struct ScanPreparationMode<'a> {
    promotion: ScanPromotionMode,
    operation_id: Option<&'a str>,
    operation_identity: Option<&'a DeferredScanOperationIdentity>,
}

struct ScanPromotionContext<'pending, 'operation_id> {
    mode: ScanPromotionMode,
    pending: &'pending mut Option<PendingScanPromotion>,
    operation_id: Option<&'operation_id str>,
    operation_identity: Option<&'operation_id DeferredScanOperationIdentity>,
}

pub(crate) struct DeferredScanOperationIdentity {
    pub(crate) repository_binding_digest: [u8; 32],
    pub(crate) configuration_digest: [u8; 32],
    pub(crate) cache_enabled: bool,
}

pub(crate) struct DeferredScanOperation<'a> {
    pub(crate) operation_id: &'a str,
    pub(crate) identity: &'a DeferredScanOperationIdentity,
}

pub(crate) struct PendingScanPromotion {
    validation: ValidatedScan,
    cache_plan: Option<ScanCachePlan>,
    store_config: StoreConfig,
}

impl PendingScanPromotion {
    pub(crate) const fn validation(&self) -> &ValidatedScan {
        &self.validation
    }

    pub(crate) fn promote(
        self,
        store: &mut Store,
        outcome: &mut ScanOutcome,
    ) -> Result<CompletedScanSnapshot> {
        let completed = store.finish_validated_scan(self.validation, true)?;
        maintain_store_after_promotion(
            store,
            outcome,
            &completed,
            self.cache_plan.as_ref(),
            &self.store_config,
        );
        Ok(completed)
    }
}

pub(crate) struct PreparedScan {
    pub(crate) outcome: ScanOutcome,
    pub(crate) promotion: Option<PendingScanPromotion>,
}

/// A failure of a full-mode Rust worker that the rust-analyzer HIR backend can
/// cause. The worker is rerun without that backend, keeping its static syntax
/// analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RustHirFailure {
    MemoryLimit,
    Crash,
}

impl RustHirFailure {
    const ALL: [Self; 2] = [Self::MemoryLimit, Self::Crash];

    fn worker_failure(self) -> WorkerFailureKind {
        match self {
            Self::MemoryLimit => WorkerFailureKind::MemoryLimit,
            Self::Crash => WorkerFailureKind::Crash,
        }
    }

    fn from_worker_failure(kind: WorkerFailureKind) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|failure| failure.worker_failure() == kind)
    }

    /// The `--hir-mode` of the rerun.
    fn hir_mode(self) -> &'static str {
        match self {
            Self::MemoryLimit => "syntax-only",
            Self::Crash => "syntax-only-after-exit",
        }
    }

    /// The coverage reason that the rerun reports.
    fn coverage_reason(self) -> &'static str {
        match self {
            Self::MemoryLimit => "rust-hir-memory-budget",
            Self::Crash => "rust-hir-worker-exit",
        }
    }
}
const RUST_SYNTAX_ONLY_FALLBACK_DIAGNOSTIC: &str = "rust-hir-syntax-only-fallback";
const RUST_SYNTAX_ONLY_FALLBACK_FAILED_DIAGNOSTIC: &str = "rust-hir-syntax-only-fallback-failed";

/// The inputs needed to rerun a repository-scope Rust work item in
/// syntax-only mode after it exceeded the worker memory budget (#538) or
/// ended abnormally (#797).
/// Rust has no finer execution unit to re-split into, so the one fallback is
/// to drop the HIR backend.
struct RustSyntaxOnlyRetry {
    request: Option<Value>,
    spec: WorkerSpec,
}

impl RustSyntaxOnlyRetry {
    fn templates(
        work: &[AnalysisWorkItem],
        execution_unit_ids: &[Option<String>],
    ) -> BTreeMap<String, Self> {
        work.iter()
            .zip(execution_unit_ids)
            .filter(|(item, execution_unit_id)| {
                item.spec.adapter == AdapterKind::Rust && execution_unit_id.is_none()
            })
            .map(|(item, _)| {
                (
                    item.unit_id.clone(),
                    Self {
                        request: item.request.clone(),
                        spec: item.spec.clone(),
                    },
                )
            })
            .collect()
    }

    /// The retry never reads or writes a unit checkpoint: a degraded result
    /// must not satisfy a later full-mode attempt.
    fn work_item(&self, unit_id: &str, hir_mode: &str) -> AnalysisWorkItem {
        let mut spec = self.spec.clone();
        spec.leading_args
            .extend(["--hir-mode", hir_mode].map(Into::into));
        AnalysisWorkItem {
            unit_id: unit_id.to_owned(),
            request: self.request.clone(),
            checkpoint_key: None,
            spec,
            read_witness: None,
            key_parts: BTreeMap::new(),
        }
    }
}

/// Loader key recording that a failed syntax-only retry left the full-mode
/// attempt in place.
const RUST_SYNTAX_ONLY_RETRY_LOADER_KEY: &str = "rust_hir_syntax_only_retry";

/// The failed full-mode attempt of a Rust unit, held aside while its
/// syntax-only retry runs.
struct RustFullModeAttempt {
    failure: Option<ScanFailure>,
    detail: Option<String>,
    prefix: Option<DeferredAnalysisFailure>,
}

/// Puts a failed retry's unit back to its full-mode attempt: the retry's own
/// staged output is discarded and the full-mode prefix and failure records
/// return, so the partial result is the one built before the retry existed.
/// A retry that violated the worker security policy keeps its own failure,
/// and its unit publishes no worker output.
fn restore_rust_full_mode_attempt(
    unit_id: &str,
    attempt: RustFullModeAttempt,
    unit_failures: &std::sync::Mutex<BTreeMap<String, ScanFailure>>,
    analysis_unit_failures: &std::sync::Mutex<BTreeMap<String, String>>,
    deferred: &std::sync::Mutex<BTreeMap<String, DeferredAnalysisFailure>>,
) {
    lock_failures(deferred).remove(unit_id);
    let mut failures = lock_failures(unit_failures);
    if failures
        .get(unit_id)
        .is_some_and(|failure| failure.security_violation)
    {
        return;
    }
    match attempt.failure {
        Some(failure) => failures.insert(unit_id.to_owned(), failure),
        None => failures.remove(unit_id),
    };
    drop(failures);
    let mut details = lock_failures(analysis_unit_failures);
    match attempt.detail {
        Some(detail) => details.insert(unit_id.to_owned(), detail),
        None => details.remove(unit_id),
    };
    drop(details);
    if let Some(prefix) = attempt.prefix {
        lock_failures(deferred).insert(unit_id.to_owned(), prefix);
    }
}

// A resource-limited prefix belongs to the attempted loader scope. Publishing
// it before re-splitting can conflict with a replacement's narrower profile.
// Spill one prefix at a time so failed units do not accumulate in memory.
struct DeferredAnalysisFailure {
    sequence: u64,
    events: tempfile::NamedTempFile,
    output: WorkerOutput,
}

impl DeferredAnalysisFailure {
    fn stage(sequence: u64, mut output: WorkerOutput) -> Result<Self> {
        let events = output.spill_events()?;
        Ok(Self {
            sequence,
            events,
            output,
        })
    }

    fn restore(mut self) -> Result<WorkerOutput> {
        self.output.restore_events(self.events)?;
        Ok(self.output)
    }
}

fn restore_deferred_analysis_failures<T>(
    execution: Result<T>,
    deferred: &std::sync::Mutex<BTreeMap<String, DeferredAnalysisFailure>>,
    mut consume: impl FnMut(&str, WorkerOutput) -> Result<bool>,
) -> Result<T> {
    // The executor can fail before returning progress, including after a
    // replacement has staged more output. Drain every unsuperseded prefix in
    // ingestion order without keeping more than one event stream in memory.
    let mut pending = std::mem::take(&mut *lock_failures(deferred))
        .into_iter()
        .collect::<Vec<_>>();
    pending.sort_unstable_by_key(|(_, failure)| failure.sequence);
    let mut restore_error = None;
    for (unit_id, failure) in pending {
        if let Err(error) = failure
            .restore()
            .and_then(|output| consume(&unit_id, output))
            .with_context(|| format!("restore partial analysis result for {unit_id}"))
            && restore_error.is_none()
        {
            restore_error = Some(error);
        }
    }
    match (execution, restore_error) {
        (Err(error), Some(restore_error)) => Err(error.context(format!(
            "partial analysis restoration also failed: {restore_error:#}"
        ))),
        (Ok(_), Some(error)) => Err(error),
        (execution, None) => execution,
    }
}

#[derive(Debug)]
struct ScanFailure {
    adapter: RepositoryAdapter,
    detail: String,
    kind: WorkerFailureKind,
    security_violation: bool,
}

impl ScanFailure {
    #[cfg(test)]
    fn with_kind(adapter: AdapterKind, detail: String, kind: WorkerFailureKind) -> Self {
        Self::with_classification(adapter, detail, kind, false)
    }

    fn with_classification(
        adapter: impl Into<RepositoryAdapter>,
        detail: String,
        kind: WorkerFailureKind,
        security_violation: bool,
    ) -> Self {
        Self {
            adapter: adapter.into(),
            detail,
            kind,
            security_violation,
        }
    }

    fn stable_identity(&self) -> String {
        format!(
            "worker-failure:{}:{}",
            self.adapter.name(),
            self.kind.as_str()
        )
    }

    fn diagnostic_message(&self) -> String {
        let identity = self.stable_identity();
        let Some(phase) = self.detail.lines().rev().find_map(|line| {
            let (_, progress) = line.split_once("depgraph-progress phase=")?;
            let phase = progress.split_whitespace().next()?;
            (!phase.is_empty()
                && phase
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
            .then_some(phase)
        }) else {
            return match self.kind {
                WorkerFailureKind::Launch => format!("{identity}; failure_phase=launch"),
                WorkerFailureKind::Other => {
                    if let Some(phase) = infer_worker_failure_phase(&self.detail) {
                        format!("{identity}; failure_phase={phase}")
                    } else {
                        identity
                    }
                }
                _ => identity,
            };
        };
        format!("{identity}; last_progress_phase={phase}")
    }
}

fn infer_worker_failure_phase(detail: &str) -> Option<&'static str> {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("inventory") {
        Some("inventory")
    } else if lower.contains("typescript") {
        Some("typescript")
    } else if lower.contains("failed to start")
        || lower.contains("failed to spawn")
        || lower.contains("no such file")
    {
        Some("launch")
    } else {
        None
    }
}

fn analysis_unit_error_detail(detail: &str) -> String {
    // Ledger metadata is a bounded single-line explanation. Raw stderr is
    // retained separately and must not make terminalization reject the row.
    let detail = detail.split("; stderr:").next().unwrap_or(detail);
    let mut result = String::new();
    for character in detail.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if result.len() + character.len_utf8() > 16 * 1024 {
            break;
        }
        result.push(character);
    }
    result
}

#[derive(Debug)]
struct WorkerPreflight {
    workers_to_run: Vec<(AdapterKind, WorkerSpec)>,
    failures: Vec<ScanFailure>,
}

fn preflight_workers(
    adapters: impl IntoIterator<Item = AdapterKind>,
    mut locate: impl FnMut(AdapterKind) -> Result<WorkerSpec>,
) -> WorkerPreflight {
    let mut workers_to_run = Vec::new();
    let mut failures = Vec::new();

    for adapter in adapters {
        match locate(adapter) {
            Ok(spec) => workers_to_run.push((adapter, spec)),
            Err(error) => {
                let error = format!("{error:#}");
                let security_violation = is_security_error(&error);
                failures.push(ScanFailure::with_classification(
                    adapter,
                    error,
                    WorkerFailureKind::Launch,
                    security_violation,
                ));
            }
        }
    }

    // A packaged release is a single attested unit. If any adapter discovers
    // a security failure, no successfully located worker may be launched.
    if failures.iter().any(|failure| failure.security_violation) {
        workers_to_run.clear();
    }

    WorkerPreflight {
        workers_to_run,
        failures,
    }
}

/// CLI の指定はこの呼び出しにだけ適用し、サービスのロック・キャンセル処理を共有する。
#[derive(Default)]
pub struct ScanOptions {
    pub exclude: Vec<String>,
    pub profiles: Vec<String>,
}

tokio::task_local! {
    static SCAN_OPTIONS: ScanOptions;
}

impl ScanOptions {
    pub async fn scan(
        self,
        service: &crate::service::DepgraphService,
        request: &crate::service::ScanRequest,
    ) -> crate::service::DepgraphServiceResult<crate::service::ScanServiceOutcome> {
        SCAN_OPTIONS.scope(self, service.scan(request)).await
    }

    pub fn with_plan<T>(
        &self,
        mut config: Config,
        plan: impl FnOnce(&Config) -> Result<T>,
    ) -> Result<T> {
        self.apply(&mut config)?;
        with_inventory_filter(&config, || plan(&config))
    }

    fn apply(&self, config: &mut Config) -> Result<()> {
        config.scan.exclude.extend_from_slice(&self.exclude);
        config.scan.exclude.sort();
        config.scan.exclude.dedup();
        if self.profiles.is_empty() {
            return Ok(());
        }
        let mut available = config
            .profiles
            .web_environments
            .iter()
            .map(|env| env.trim().to_lowercase())
            .filter(|env| !env.is_empty())
            .collect::<BTreeSet<_>>();
        // Web ワーカーも空の環境リストには既定値を使う。
        if available.is_empty() {
            available.extend(crate::config::ProfileConfig::default().web_environments);
        }
        let mut environments = BTreeSet::new();
        for name in &self.profiles {
            if AdapterKind::from_name(name).is_some() || name == "python" {
                config.selected_languages.insert(name.clone());
            } else if available.contains(name) {
                environments.insert(name.clone());
            } else {
                return Err(ScanInputError::UnknownProfile(name.clone()).into());
            }
        }
        if !environments.is_empty() && config.selected_languages.insert("web".to_owned()) {
            config.profiles.web_environments = environments.into_iter().collect();
        }
        Ok(())
    }
}

pub async fn run_scan(
    store: &mut Store,
    root: PathBuf,
    config: &Config,
    strict: bool,
) -> Result<ScanOutcome> {
    run_scan_with_cache_mode(store, root, config, strict, ScanCacheMode::Enabled).await
}

pub async fn run_scan_with_cache_mode(
    store: &mut Store,
    root: PathBuf,
    config: &Config,
    strict: bool,
    cache_mode: ScanCacheMode,
) -> Result<ScanOutcome> {
    let cancellation = CancellationToken::new();
    let scan = run_scan_with_cache_mode_and_cancellation(
        store,
        root,
        config,
        strict,
        cache_mode,
        cancellation.clone(),
    );
    tokio::pin!(scan);
    tokio::select! {
        outcome = &mut scan => outcome,
        signal = tokio::signal::ctrl_c() => {
            signal.context("failed to listen for scan cancellation")?;
            cancellation.cancel();
            scan.await
        }
    }
}

pub async fn run_scan_with_cache_mode_and_cancellation(
    store: &mut Store,
    root: PathBuf,
    config: &Config,
    strict: bool,
    cache_mode: ScanCacheMode,
    cancellation: CancellationToken,
) -> Result<ScanOutcome> {
    let prepared = prepare_scan_with_cache_mode_and_cancellation(
        store,
        root,
        config,
        strict,
        cache_mode,
        cancellation,
        ScanPreparationMode {
            promotion: ScanPromotionMode::Immediate,
            operation_id: None,
            operation_identity: None,
        },
    )
    .await?;
    debug_assert!(prepared.promotion.is_none());
    Ok(prepared.outcome)
}

pub(crate) async fn prepare_deferred_scan_with_cache_mode_and_cancellation(
    store: &mut Store,
    root: PathBuf,
    config: &Config,
    strict: bool,
    cache_mode: ScanCacheMode,
    cancellation: CancellationToken,
    operation: Option<DeferredScanOperation<'_>>,
) -> Result<PreparedScan> {
    prepare_scan_with_cache_mode_and_cancellation(
        store,
        root,
        config,
        strict,
        cache_mode,
        cancellation,
        ScanPreparationMode {
            promotion: ScanPromotionMode::Deferred,
            operation_id: operation.as_ref().map(|operation| operation.operation_id),
            operation_identity: operation.map(|operation| operation.identity),
        },
    )
    .await
}

async fn prepare_scan_with_cache_mode_and_cancellation(
    store: &mut Store,
    root: PathBuf,
    config: &Config,
    strict: bool,
    cache_mode: ScanCacheMode,
    cancellation: CancellationToken,
    mode: ScanPreparationMode<'_>,
) -> Result<PreparedScan> {
    let _budget = crate::analysis_execution::ScanBudgetGuard::start(
        config.scan.total_budget_seconds,
        &cancellation,
    );
    let total_started = Instant::now();
    let mut pending_promotion = None;
    let mut promotion = ScanPromotionContext {
        mode: mode.promotion,
        pending: &mut pending_promotion,
        operation_id: mode.operation_id,
        operation_identity: mode.operation_identity,
    };
    let mut effective = Cow::Borrowed(config);
    SCAN_OPTIONS
        .try_with(|options| {
            if options.profiles.is_empty() && options.exclude.is_empty() {
                return Ok(());
            }
            options.apply(effective.to_mut())
        })
        .unwrap_or(Ok(()))?;
    let mut filter = InventoryFilter::new(&effective)?;
    filter.store_path = store.database_path();
    let mut store = store.with_background_checkpoints()?;
    let scanned = SCAN_FILTER
        .scope(
            filter,
            run_scan_with_cache_mode_and_cancellation_inner(
                &mut store,
                root,
                &effective,
                strict,
                cache_mode,
                cancellation,
                &mut promotion,
            ),
        )
        .await;
    let stopped = store.stop();
    let mut outcome = scanned?;
    stopped?;
    if scan_profile_enabled() {
        let dependency_sites = outcome.coverage.dependency_sites;
        let performance = outcome
            .performance
            .get_or_insert_with(|| ScanPerformance { phases: Vec::new() });
        performance.phases.push(ScanPhasePerformance {
            phase: "core_scan_total".into(),
            duration_ms: elapsed_ms(total_started),
            items: dependency_sites,
            bytes: 0,
        });
    }
    Ok(PreparedScan {
        outcome,
        promotion: pending_promotion,
    })
}

/// Run worker analysis under cache, cancellation and promotion constraints.
/// Source batches replay their unit ledger before the completed graph is promoted.
async fn run_scan_with_cache_mode_and_cancellation_inner(
    store: &mut Store,
    root: PathBuf,
    config: &Config,
    strict: bool,
    cache_mode: ScanCacheMode,
    cancellation: CancellationToken,
    promotion: &mut ScanPromotionContext<'_, '_>,
) -> Result<ScanOutcome> {
    let setup_started = Instant::now();
    let root = root
        .canonicalize()
        .with_context(|| format!("failed to canonicalize {}", root.display()))?;
    if root.parent().is_none() {
        anyhow::bail!(
            "security policy violation: a filesystem root cannot be used as a safe scan root"
        );
    }
    let profile_plan = plan_repository_profiles(&root, config, None)?.plan;
    validate_profile_selection_plan(&profile_plan)?;
    let scan_id = match promotion.operation_id {
        Some(operation_id)
            if !operation_id.is_empty()
                && operation_id.len() <= 512
                && !operation_id.chars().any(char::is_control) =>
        {
            scan_attempt_id(operation_id)
        }
        Some(_) => anyhow::bail!("deferred scan operation identity is invalid"),
        None => Uuid::new_v4().to_string(),
    };
    let source_revision = git_source_revision(&root);
    let health_provenance = ScanHealthProvenance {
        policy_config_digest: health_policy_config_digest(&config.policy)
            .context("failed to normalize health policy identity")?,
        analyzer_version: HEALTH_ANALYZER_VERSION.to_owned(),
        finding_contract_version: HEALTH_FINDING_CONTRACT_VERSION.to_owned(),
    };
    if let Some(identity) = promotion.operation_identity {
        store.start_scan_for_operation(
            &scan_id,
            &root,
            strict,
            source_revision.as_deref(),
            &ScanOperationStagingIdentity {
                operation_id: promotion
                    .operation_id
                    .context("operation-owned scan has no operation identity")?,
                repository_binding_digest: &identity.repository_binding_digest,
                configuration_digest: &identity.configuration_digest,
                cache_enabled: identity.cache_enabled,
            },
        )?;
    } else {
        store.start_scan_with_revision(&scan_id, &root, strict, source_revision.as_deref())?;
    }
    store.bind_scan_health_provenance(&scan_id, &health_provenance)?;
    let profile_status = profile_selection_doctor_status(&profile_plan, strict)?;
    if !profile_status.default_profile_matrix_complete {
        add_core_diagnostic(
            store,
            &scan_id,
            if strict { "error" } else { "warning" },
            "default-profile-matrix-incomplete",
            "default profile selection is incomplete; inspect `depgraph profiles plan`",
            &profile_plan.plan_id,
        )?;
        if strict {
            return finish_non_promoted_scan(
                store,
                &scan_id,
                "policy_failed",
                Some("strict default profile selection is incomplete"),
                1,
                &cancellation,
            );
        }
    }
    if cancellation.is_cancelled() {
        return cancel_scan(store, &scan_id);
    }

    let initial_inventory = match build_repository_file_inventory(&root) {
        Ok(inventory) => inventory,
        Err(error) => {
            record_cache_rejection(store, &scan_id, "workspace-detection-failed")?;
            add_core_diagnostic(
                store,
                &scan_id,
                "error",
                "workspace-detection-failed",
                &format!("{error:#}"),
                "workspace-detection-failed",
            )?;
            return finish_non_promoted_scan(
                store,
                &scan_id,
                "failed",
                Some(&error.to_string()),
                3,
                &cancellation,
            );
        }
    };
    let mut adapters = detect_adapters_from_paths(&initial_inventory.paths);
    if !config.selected_languages.is_empty() {
        adapters.retain(|adapter| config.selected_languages.contains(adapter.name()));
    }
    if cancellation.is_cancelled() {
        return cancel_scan(store, &scan_id);
    }

    let python_detected = adapters.contains(&RepositoryAdapter::Python);
    let scheduled = adapters.into_iter().filter_map(|adapter| match adapter {
        RepositoryAdapter::Scheduled(kind) => Some(kind),
        RepositoryAdapter::Python => None,
    });
    let mut located = locate_workers(scheduled)
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let located_adapters = located.keys().copied().collect::<Vec<_>>();
    let WorkerPreflight {
        mut workers_to_run,
        mut failures,
    } = preflight_workers(located_adapters, |adapter| {
        located
            .remove(&adapter)
            .expect("located map contains every requested adapter")
    });
    let python = if python_detected && !failures.iter().any(|f| f.security_violation) {
        match preflight_python_worker(&root, &cancellation).await {
            Ok(spec) => Some(spec),
            Err(error) => {
                let detail = format!("{error:#}");
                let security = is_security_error(&detail);
                if security {
                    workers_to_run.clear();
                }
                if !security && !strict && !workers_to_run.is_empty() {
                    add_core_diagnostic(
                        store,
                        &scan_id,
                        "warning",
                        "python-worker-unavailable",
                        &detail,
                        "python-worker-unavailable",
                    )?;
                } else {
                    failures.push(ScanFailure::with_classification(
                        RepositoryAdapter::Python,
                        detail,
                        WorkerFailureKind::Launch,
                        security,
                    ));
                }
                None
            }
        }
    } else {
        None
    };
    // Scoped to this scan: shared across preflight cache setup, worker probes,
    // analysis scheduling, unit validations, and postflight verification.
    let tool_fingerprints = ToolFingerprintMemo::default();
    let mut cache_plan = None;
    let mut preflight_inventory = None;
    let mut probed_capabilities = BTreeMap::new();
    // V2 must replay its unit checkpoints so this attempt has a verified unit
    // ledger and observable reuse. Preserve the whole-snapshot shortcut for
    // older workers; a failed capability probe cannot authorize that shortcut.
    let mut whole_snapshot_cache_allowed = true;
    if cache_mode == ScanCacheMode::Enabled {
        for (adapter, spec) in &workers_to_run {
            if !matches!(adapter, AdapterKind::Go | AdapterKind::Web) {
                continue;
            }
            match probe_worker_version_with_cancellation_and_memo(
                spec,
                &root,
                &cancellation,
                Some(&tool_fingerprints),
            )
            .await
            {
                Ok(version) => {
                    let capabilities = worker_capabilities(&version);
                    let supports_batches = capabilities
                        .iter()
                        .any(|capability| capability == "analysis-source-batch-v1");
                    probed_capabilities.insert(*adapter, capabilities);
                    if supports_batches {
                        whole_snapshot_cache_allowed = false;
                        break;
                    }
                }
                Err(_) => {
                    whole_snapshot_cache_allowed = false;
                    break;
                }
            }
        }
    }
    if cache_mode == ScanCacheMode::Disabled {
        record_cache_rejection(store, &scan_id, "disabled-by-request")?;
    } else if !failures.is_empty() || (python_detected && python.is_none()) {
        record_cache_rejection(store, &scan_id, "worker-preflight-failed")?;
    } else {
        let (preparation, captured_inventory) = prepare_scan_cache_with(
            &tool_fingerprints,
            ToolOutputCheck::Memoized,
            &root,
            config,
            &workers_to_run,
            store.database_path().as_deref(),
            &profile_plan.plan_id,
            Some(&initial_inventory.paths),
            true,
        );
        preflight_inventory = captured_inventory;
        match preparation
            .with_python(python.as_ref(), &tool_fingerprints, &root, &cancellation)
            .await
        {
            ScanCachePreparation::Rejected(rejection) => {
                record_cache_preparation_rejection(store, &scan_id, &rejection)?;
            }
            ScanCachePreparation::Ready(plan) => {
                if let Some(semantic_key) = &plan.semantic {
                    if !whole_snapshot_cache_allowed {
                        store.record_cache_event(
                            Some(&scan_id),
                            None,
                            CacheLayer::Semantic,
                            Some(&semantic_key.key),
                            "reject",
                            "analysis-unit-cache-requires-unit-replay",
                        )?;
                    } else if let Some(hit) =
                        store.lookup_scan_cache(&plan.syntax, semantic_key, &scan_id)?
                    {
                        if cancellation.is_cancelled() {
                            return cancel_scan(store, &scan_id);
                        }
                        let profile_plan_unchanged = plan_repository_profiles(&root, config, None)
                            .is_ok_and(|preview| preview.plan.plan_id == profile_plan.plan_id);
                        if !profile_plan_unchanged {
                            store.clone_completed_scan_into_staging(hit.snapshot_id(), &scan_id)?;
                            record_cache_rejection(
                                store,
                                &scan_id,
                                "profile-planning-input-changed-before-cache-hit-promotion",
                            )?;
                            add_core_diagnostic(
                                store,
                                &scan_id,
                                "error",
                                "profile-planning-input-changed",
                                "profile planning input changed before the cached scan could be promoted",
                                "profile-planning-input-changed-before-cache-hit-promotion",
                            )?;
                            store.mark_coverage_incomplete(
                                &scan_id,
                                "profile-planning-input-changed-before-cache-hit-promotion",
                            )?;
                            return finish_non_promoted_scan(
                                store,
                                &scan_id,
                                "partial",
                                Some("profile planning input changed before cache-hit promotion"),
                                3,
                                &cancellation,
                            );
                        }
                        match validate_scan_cache_hit_inputs(&root, &plan) {
                            Err(rejection) => {
                                record_cache_preparation_rejection(store, &scan_id, &rejection)?;
                            }
                            Ok(()) => {
                                let cached_coverage = hit.coverage();
                                let requires_full_validation = !config.policy.rules.is_empty()
                                    || (strict && violates_strict_policy(cached_coverage, config));
                                if requires_full_validation {
                                    if plan.has_symlink_proofs() {
                                        record_cache_rejection(
                                            store,
                                            &scan_id,
                                            "symlink-cache-hit-policy-requires-rescan",
                                        )?;
                                    } else {
                                        store.clone_completed_scan_into_staging(
                                            hit.snapshot_id(),
                                            &scan_id,
                                        )?;
                                        return complete_scan_with_mode(
                                            store,
                                            &scan_id,
                                            strict,
                                            config,
                                            None,
                                            &cancellation,
                                            promotion,
                                        );
                                    }
                                } else {
                                    if promotion.mode == ScanPromotionMode::Deferred {
                                        store.clone_completed_scan_into_staging(
                                            hit.snapshot_id(),
                                            &scan_id,
                                        )?;
                                        return complete_scan_with_mode(
                                            store,
                                            &scan_id,
                                            strict,
                                            config,
                                            None,
                                            &cancellation,
                                            promotion,
                                        );
                                    }
                                    let mut outcome = ScanOutcome {
                                        scan_id: scan_id.clone(),
                                        status: "completed".to_owned(),
                                        exit_code: 0,
                                        error: None,
                                        coverage: cached_coverage.clone(),
                                        diagnostics: hit.diagnostics().to_vec(),
                                        cache_events: Vec::new(),
                                        policy: None,
                                        performance: None,
                                        analysis: None,
                                        analysis_coverage: None,
                                    };
                                    match promote_validated_scan_cache_hit_if_active(
                                        store,
                                        &scan_id,
                                        &root,
                                        &plan,
                                        &hit,
                                        &cancellation,
                                    ) {
                                        Some(Ok(())) => {
                                            outcome.cache_events =
                                                store.cache_events_for_scan(&scan_id)?;
                                            return Ok(outcome);
                                        }
                                        Some(Err(error)) => {
                                            if let Some(rejection) =
                                                error.downcast_ref::<CacheRejection>()
                                            {
                                                record_cache_preparation_rejection(
                                                    store, &scan_id, rejection,
                                                )?;
                                            } else {
                                                tracing::warn!(
                                                    scan_id,
                                                    error = %error,
                                                    "validated semantic cache hit could not be promoted"
                                                );
                                                store.record_cache_event(
                                                    Some(&scan_id),
                                                    None,
                                                    CacheLayer::Semantic,
                                                    Some(&semantic_key.key),
                                                    "reject",
                                                    "promotion-proof-invalidated",
                                                )?;
                                            }
                                        }
                                        None => return cancel_scan(store, &scan_id),
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let _ = store.lookup_snapshot_cache(&plan.syntax, Some(&scan_id), None)?;
                    store.record_cache_event(
                        Some(&scan_id),
                        None,
                        CacheLayer::Semantic,
                        None,
                        "reject",
                        plan.semantic_reject_reason
                            .unwrap_or("semantic-identity-unavailable"),
                    )?;
                }
                cache_plan = Some(plan);
            }
        }
    }
    if cancellation.is_cancelled() {
        return cancel_scan(store, &scan_id);
    }

    let setup_ms = elapsed_ms(setup_started);
    let worker_started = Instant::now();
    let cache_workers = cache_plan.as_ref().map(|_| workers_to_run.clone());
    let initial_content_digest = cache_plan
        .as_ref()
        .and_then(|plan| plan.syntax.dimensions.get("file_content").cloned());
    let checkpoint_store_path = store.database_path();
    let execution_context = AnalysisExecutionContext {
        root: &root,
        scan_id: &scan_id,
        config,
        cache_mode,
        cancellation: &cancellation,
        tool_fingerprints: &tool_fingerprints,
    };
    let schedule = prepare_analysis_schedule(
        &execution_context,
        workers_to_run,
        checkpoint_store_path.as_deref(),
        &profile_plan.plan_id,
        initial_content_digest,
        preflight_inventory,
        &probed_capabilities,
    )
    .await?;
    let analysis_plan = schedule.plan;
    let plan_matches_preflight_inventory = schedule.plan_matches_preflight_inventory;
    let mut split_plan = schedule.split_plan;
    let resplit_context = schedule.resplit;
    let mut execution_unit_ids = schedule.execution_unit_ids;
    if let Some(split_plan) = &split_plan {
        tracing::debug!(
            split_plan_id = %split_plan.split_plan_id,
            execution_units = split_plan.execution_units.len(),
            waves = split_plan.parallelism.waves.len(),
            effective_concurrency = split_plan.parallelism.effective_concurrency,
            "analysis split plan decided before worker admission"
        );
    }
    let analysis_input_proof = schedule.input_proof;
    let mut ledger_records = analysis_ledger_records(
        &scan_id,
        &schedule.work,
        analysis_plan.as_ref(),
        python.is_some(),
    );
    let unit_count = ledger_records.len();
    let analysis_contract = analysis_contract_version(&ledger_records);
    store.initialize_analysis_unit_ledger(
        &scan_id,
        analysis_contract,
        analysis_plan.as_ref().map(|plan| plan.plan_id.as_str()),
        analysis_plan
            .as_ref()
            .map(|plan| plan.input_digest.as_str()),
        &ledger_records,
    )?;
    // What each unit returns, by unit ID, for the next scan to compare with.
    let mut results = BTreeMap::new();
    let scan_inputs = cache_plan
        .as_ref()
        .filter(|_| promotion.mode == ScanPromotionMode::Immediate)
        .map(|plan| ScanInputs::of(plan, config, &profile_plan.plan_id))
        .transpose()?;
    let digest_of = |events: &WorkerEvents, is_complete: bool| {
        (scan_inputs.is_some() && is_complete)
            .then(|| repeated_scan::result_digest(events, &scan_id))
            .flatten()
    };
    let checkpoints = checkpoint_store_path
        .as_deref()
        .filter(|_| scan_inputs.is_some())
        .and_then(|path| {
            UnitCheckpointStore::open(path, config.scan.max_protocol_bytes)
                .inspect_err(|error| {
                    tracing::warn!(scan_id, %error, "analysis checkpoints cannot be used");
                })
                .ok()
        })
        .map(Arc::new);
    let scan_before = match (&scan_inputs, &checkpoints) {
        (Some(inputs), Some(checkpoints)) => {
            let snapshot_id = store.copyable_snapshot(&scan_id).unwrap_or_else(|error| {
                tracing::warn!(scan_id, %error, "the stored scan cannot be compared with");
                None
            });
            repeated_scan::read_scan_before(checkpoints, inputs, snapshot_id.as_deref())
        }
        _ => None,
    };
    // Runs after the last result was read, however the scan ends.
    let checkpoint_pruning = checkpoints.clone().map(PruneGuard);
    let mut checkpoint_notes = CheckpointNotes::new();
    let stored_results_before = scan_before
        .as_ref()
        .map(|it| it.record.stored_results.clone());
    let mut stored_results = StoredResults::new();
    // Keeps, for the next scan, what no checkpoint holds.
    let store_result = |before: Option<&RepeatedScan>,
                        unit_id: &str,
                        digest: &str,
                        events: &WorkerEvents|
     -> Option<StoredEvents> {
        if let Some(stored) = before.and_then(|scan| scan.stored_result(unit_id, digest)) {
            return Some(stored.clone());
        }
        if cancellation.is_cancelled() {
            return None;
        }
        checkpoints
            .as_ref()?
            .store_result(&scan_id, unit_id, events)
            .unwrap_or_else(|error| {
                tracing::warn!(unit_id, %error, "the result of a unit could not be stored");
                None
            })
    };
    let mut repeated = None;
    if let Some(before) = scan_before {
        // A policy is evaluated on the rows of its own scan.
        let is_repeat = before.has_same_inputs
            && config.policy.rules.is_empty()
            && matches!(store.repeatable_snapshot(&scan_id), Ok(Some(_)));
        let seal_check = store.start_seal_check(&before.record.snapshot_id);
        let mut scan = RepeatedScan::new(before, is_repeat, seal_check);
        repeated = scan.has_copy_if_needed(store, &scan_id).then_some(scan);
    }
    let known_checkpoints = scan_inputs.is_some().then(|| {
        let notes = repeated.as_ref().map(RepeatedScan::checkpoint_notes);
        KnownCheckpoints::new(notes.cloned().unwrap_or_default())
    });
    // 再分割で増える行の後に Python の進捗と台帳を同じ順で追加する。
    let python_work = python.as_ref().map(|spec| {
        let record = ledger_records
            .pop()
            .expect("Python is the final repository unit");
        (spec, record)
    });
    let profiling = scan_profile_enabled();
    let mut performance_phases = Vec::new();
    let mut protocol_event_count = 0_u64;
    let mut ingest_ms = 0_u64;
    let mut ingested = IngestedResults::default();
    // Failures are keyed by work unit so a re-split can withdraw the failure
    // of a superseded unit before its replacements run (a replacement that
    // owns the same paths shares the unit ID); they join `failures` once
    // execution has ended.
    let analysis_unit_failures = std::sync::Mutex::new(BTreeMap::<String, String>::new());
    let unit_failures = std::sync::Mutex::new(BTreeMap::<String, ScanFailure>::new());
    let deferred_failures =
        std::sync::Mutex::new(BTreeMap::<String, DeferredAnalysisFailure>::new());
    let deferred_sequence = AtomicU64::new(0);
    let defer_resource_prefixes = AtomicBool::new(resplit_context.is_some());
    let rust_syntax_only_retries =
        RustSyntaxOnlyRetry::templates(&schedule.work, &execution_unit_ids);
    // The prefix of a Rust failure that is retried is held back like a re-split prefix so a
    // successful syntax-only retry replaces it instead of merging with it.
    let defer_rust_full_mode_prefixes = AtomicBool::new(!rust_syntax_only_retries.is_empty());
    // While a syntax-only retry runs, any failed output is held back too: a
    // failed retry restores the full-mode prefix instead of merging with it.
    let defer_rust_retry_failures = AtomicBool::new(false);
    let mut rust_syntax_only_fallback_applied = false;
    // The results that a copied graph may hold already are compared first.
    let may_ingest_ahead = repeated.is_none();
    let results_ahead = ResultsAhead::default();
    let mut ingest = |store: &mut Store, unit_id: &str, output: WorkerOutput| -> Result<bool> {
        let ahead = results_ahead.take_of(store, &output)?;
        let adapter = output.adapter;
        let failure_kind = output.failure_kind;
        let security_violation = output.security_violation;
        let deferred_resource_limit = defer_resource_prefixes.load(Ordering::Relaxed)
            && matches!(
                failure_kind,
                Some(
                    WorkerFailureKind::MemoryLimit
                        | WorkerFailureKind::Timeout
                        | WorkerFailureKind::OutputLimit
                )
            );
        let deferred_rust_full_mode_failure = defer_rust_full_mode_prefixes.load(Ordering::Relaxed)
            && adapter == AdapterKind::Rust
            && failure_kind
                .and_then(RustHirFailure::from_worker_failure)
                .is_some();
        let deferred_rust_retry_failure = defer_rust_retry_failures.load(Ordering::Relaxed)
            && adapter == AdapterKind::Rust
            && (failure_kind.is_some() || output.error.is_some());
        let defer_prefix = !security_violation
            && (deferred_resource_limit
                || deferred_rust_full_mode_failure
                || deferred_rust_retry_failure);
        let result = if defer_prefix {
            store.save_adapter_log(
                &scan_id,
                adapter.name(),
                &output.stderr,
                output.stderr_truncated,
            )?;
            let detail = output
                .error
                .clone()
                .unwrap_or_else(|| "worker resource limit".to_owned());
            lock_failures(&deferred_failures).insert(
                unit_id.to_owned(),
                DeferredAnalysisFailure::stage(
                    deferred_sequence.fetch_add(1, Ordering::Relaxed),
                    output,
                )?,
            );
            Err(anyhow::anyhow!(
                "{} worker failed: {detail}",
                adapter.name()
            ))
        } else {
            match bind_worker_output_to_profile_plan(output, &profile_plan) {
                Ok(output) => ingest_unit_output(store, &scan_id, output, &mut ingested, ahead),
                // Ingestion retains worker stderr as an adapter log; a binding
                // rejection must keep that diagnosis trail available too.
                Err(binding) => {
                    store.discard_rows_ahead()?;
                    store.save_adapter_log(
                        &scan_id,
                        adapter.name(),
                        &binding.stderr,
                        binding.stderr_truncated,
                    )?;
                    Err(binding.error)
                }
            }
        };
        match result {
            Ok(()) => Ok(true),
            Err(error) => {
                lock_failures(&analysis_unit_failures).insert(
                    unit_id.to_owned(),
                    analysis_unit_error_detail(&format!("{error:#}")),
                );
                lock_failures(&unit_failures).insert(
                    unit_id.to_owned(),
                    ScanFailure::with_classification(
                        adapter,
                        format!("{error:#}"),
                        failure_kind.unwrap_or(WorkerFailureKind::Other),
                        security_violation,
                    ),
                );
                Ok(false)
            }
        }
    };
    let mut consume = |store: &mut Store,
                       unit_id: &str,
                       output: UnitOutput,
                       checkpoint: Option<Arc<KnownCheckpoint>>|
     -> Result<bool> {
        let ingest_started = Instant::now();
        let (output, digest) = match (output, &repeated) {
            (UnitOutput::Unread(unread), Some(scan)) => {
                let digest = scan.digest_of(unit_id).cloned();
                (UnitOutput::Unread(unread), digest)
            }
            (output, _) => {
                let (output, staged) = match output {
                    UnitOutput::Read(output, staged) => (output, staged),
                    UnitOutput::Unread(unread) => (unread.read(&execution_context), None),
                };
                let digest = digest_of(&output.events, output.error.is_none());
                (UnitOutput::Read(output, staged), digest)
            }
        };
        if profiling {
            protocol_event_count += match &output {
                UnitOutput::Read(output, _) => {
                    performance_phases.extend(worker_phase_performance(output));
                    output.events.len() as u64
                }
                UnitOutput::Unread(_) => checkpoint.as_ref().map_or(0, |it| it.events.count),
            };
        }
        if let (UnitOutput::Read(output, _), None, Some(digest)) = (&output, &checkpoint, &digest) {
            let stored = store_result(repeated.as_ref(), unit_id, digest, &output.events);
            stored_results.extend(stored.map(|stored| (unit_id.to_owned(), stored)));
        }
        let to_ingest = match repeated.as_mut() {
            Some(scan) => scan.hold(unit_id, output, digest.as_deref(), checkpoint.as_deref()),
            None => Some(output),
        };
        if cancellation.is_cancelled() {
            // What is held back is not stored any more.
            if let Some(scan) = &mut repeated {
                scan.drop_copy_of_cancelled(store);
            }
        } else if to_ingest.is_some()
            || repeated
                .as_mut()
                .is_some_and(|scan| !scan.has_copy_if_needed(store, &scan_id))
        {
            if let Some(known) = &known_checkpoints {
                known.forget();
            }
            ingest_held_results(store, &execution_context, &mut repeated, &mut ingest)?;
        }
        let complete = match to_ingest {
            Some(output) => ingest(store, unit_id, output.read(&execution_context))?,
            None => true,
        };
        results.extend(digest.map(|digest| (unit_id.to_owned(), digest)));
        checkpoint_notes.extend(checkpoint.map(|checkpoint| (unit_id.to_owned(), checkpoint)));
        ingest_ms += elapsed_ms(ingest_started);
        Ok(complete)
    };
    let reuse_validation_ms = AtomicU64::new(0);
    let reuse_validation_count = AtomicU64::new(0);
    let checkpoint_validation_ms = AtomicU64::new(0);
    let checkpoint_validation_count = AtomicU64::new(0);
    let validate = |item: &AnalysisWorkItem, validation| {
        let started = profiling.then(Instant::now);
        let valid = validate_work_inputs(
            &execution_context,
            item,
            checkpoint_store_path.as_deref(),
            &profile_plan.plan_id,
            analysis_input_proof.as_deref(),
            validation,
        );
        if let Some(started) = started {
            let (duration, count) = match validation {
                AnalysisInputValidation::Reuse => (&reuse_validation_ms, &reuse_validation_count),
                AnalysisInputValidation::CheckpointWrite => {
                    (&checkpoint_validation_ms, &checkpoint_validation_count)
                }
            };
            duration.fetch_add(elapsed_ms(started), Ordering::Relaxed);
            count.fetch_add(1, Ordering::Relaxed);
        }
        valid
    };
    let mut superseded_indices = BTreeSet::new();
    let execution = async {
        let executed = execute_analysis_units_with_known(
            store,
            &execution_context,
            schedule.work,
            &mut consume,
            &validate,
            known_checkpoints.as_ref(),
            may_ingest_ahead.then_some(&results_ahead),
        )
        .await;
        // An executor that failed may leave rows of a result that never came.
        store.discard_rows_ahead()?;
        let mut analysis = executed?;
        let mut consume = |store: &mut Store, unit_id: &str, output: WorkerOutput| {
            consume(store, unit_id, UnitOutput::Read(output, None), None)
        };
        // A unit whose worker exceeded its memory, time, or output limit is re-planned at
        // the next finer boundary of the same discovery plan; its replacements
        // run in the same attempt and its failure is withdrawn.  The superseded
        // attempt stays visible in the progress ledger as a failed unit.
        if let (Some(plan), Some(current), Some(resplit)) = (
            analysis_plan.as_ref(),
            split_plan.as_mut(),
            resplit_context.as_ref(),
        ) {
            let mut attempted = BTreeSet::new();
            while !cancellation.is_cancelled() {
                let Some((execution_unit_id, trigger)) =
                    analysis
                        .units
                        .iter()
                        .enumerate()
                        .find_map(|(index, progress)| {
                            if superseded_indices.contains(&index)
                                || progress.status != "failed"
                                || lock_failures(&unit_failures)
                                    .get(&progress.unit_id)
                                    .is_some_and(|failure| failure.security_violation)
                            {
                                return None;
                            }
                            let trigger = match progress.failure_reason.as_deref()? {
                                "memory-limit" => AnalysisResplitTrigger::WorkerMemory,
                                "timeout" => AnalysisResplitTrigger::WorkerTimeout,
                                "output-limit" => AnalysisResplitTrigger::OutputLimit,
                                _ => return None,
                            };
                            let id = execution_unit_ids.get(index)?.clone()?;
                            (!attempted.contains(&id)).then_some((id, trigger))
                        })
                else {
                    break;
                };
                attempted.insert(execution_unit_id.clone());
                let resplit_plan = resplit_execution_unit(
                    plan,
                    current,
                    &resplit.split_input,
                    &execution_unit_id,
                    trigger,
                )?;
                let superseded = execution_unit_ids
                    .iter()
                    .enumerate()
                    .filter(|(_, id)| {
                        id.as_ref()
                            .is_some_and(|id| resplit_plan.superseded_execution_unit_ids.contains(id))
                    })
                    .map(|(index, _)| index)
                    .collect::<Vec<_>>();
                // Only a failed attempt is withdrawn: an ingested result is never
                // removed, and retained siblings must keep their chunk numbering
                // because their profiles already carry it. The planner stamps that
                // numbering at the initial partition and keeps it for every batch
                // that is not itself refined.
                let withdrawable = superseded.len() == resplit_plan.superseded_execution_unit_ids.len()
                    && superseded.iter().all(|index| {
                        let unit = &analysis.units[*index];
                        unit.status == "failed"
                            && !lock_failures(&unit_failures)
                                .get(&unit.unit_id)
                                .is_some_and(|failure| failure.security_violation)
                    })
                    && resplit_plan.retained_chunk_numbering_unchanged(current);
                let applied = resplit_plan.outcome == AnalysisResplitOutcome::Split && withdrawable;
                let disposition = match (resplit_plan.outcome, withdrawable) {
                    (AnalysisResplitOutcome::Split, true) => "applied",
                    (AnalysisResplitOutcome::Split, false) => "deferred",
                    (AnalysisResplitOutcome::Unsplittable, _) => "unsplittable",
                };
                let message = format!(
                    "analysis re-split {disposition}: execution unit {execution_unit_id} ({}) {} -> {}{}; superseded {}, replacements {}",
                    trigger.as_str(),
                    resplit_plan.previous_split_plan_id,
                    resplit_plan.split_plan_id,
                    resplit_plan
                        .unsplittable_reason
                        .map(|reason| format!(" ({})", reason.as_str()))
                        .unwrap_or_default(),
                    resplit_plan.superseded_execution_unit_ids.len(),
                    resplit_plan.replacement_execution_unit_ids.len(),
                );
                tracing::info!(%message);
                add_core_diagnostic(
                    store,
                    &scan_id,
                    "info",
                    "analysis-resplit",
                    &message,
                    &format!("{}:{}", resplit_plan.split_plan_id, execution_unit_id),
                )?;
                if !applied {
                    continue;
                }
                let replacement_ids = resplit_plan
                    .replacement_execution_unit_ids
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let (replacement_execution_ids, replacement_work): (Vec<_>, Vec<_>) = resplit
                    .work_items(
                        &execution_context,
                        plan,
                        &resplit_plan.plan,
                        &replacement_ids,
                    )
                    .into_iter()
                    .unzip();
                let replacement_records =
                    analysis_ledger_records(&scan_id, &replacement_work, Some(plan), false);
                let superseded_records = superseded
                    .iter()
                    .map(|index| ledger_records[*index].clone())
                    .collect::<Vec<_>>();
                store.resplit_analysis_unit_ledger(
                    &scan_id,
                    &superseded_records,
                    &replacement_records,
                )?;
                for index in superseded {
                    superseded_indices.insert(index);
                    let unit_id = &analysis.units[index].unit_id;
                    lock_failures(&deferred_failures).remove(unit_id);
                    lock_failures(&unit_failures).remove(unit_id);
                    lock_failures(&analysis_unit_failures).remove(unit_id);
                    let loader = &mut analysis.units[index].loader;
                    loader.insert("analysis_resplit".to_owned(), "superseded".to_owned());
                    loader.insert(
                        "analysis_resplit_split_plan_id".to_owned(),
                        resplit_plan.split_plan_id.clone(),
                    );
                }
                *current = resplit_plan.plan;
                resplit.remember_refinements(current);
                let retained_typed = retained_typed_reference_fingerprints(
                    &analysis,
                    &execution_unit_ids,
                    current,
                    &resplit_plan.retained_execution_unit_ids,
                );
                // Replacements are observed after every unit of the attempt,
                // where they are appended below, so observed indices keep
                // matching `analysis.units`.
                let replacement_progress = observe_analysis_replacement_units(
                    &analysis,
                    execute_analysis_units_with_retained_typed(
                        store,
                        &execution_context,
                        replacement_work,
                        &mut consume,
                        &validate,
                        &retained_typed,
                    ),
                )
                .await?;
                ledger_records.extend(replacement_records);
                execution_unit_ids.extend(replacement_execution_ids.into_iter().map(Some));
                for mut unit in replacement_progress.units {
                    unit.loader
                        .insert("analysis_resplit".to_owned(), "replacement".to_owned());
                    unit.loader.insert(
                        "analysis_resplit_split_plan_id".to_owned(),
                        current.split_plan_id.clone(),
                    );
                    analysis.units.push(unit);
                }
                if replacement_progress.stop_reason.is_some() {
                    analysis.stop_reason = replacement_progress.stop_reason;
                }
                // The observer has the replacements, but not their tags.
                publish_progress(&analysis);
            }
        }
        // A repository-scope Rust unit cannot be re-split, so a memory-limit
        // failure or an abnormal exit is retried once without the HIR backend.
        // Only success withdraws the failure; a failed retry is reported as before.
        for index in 0..analysis.units.len() {
            if cancellation.is_cancelled() {
                break;
            }
            let progress = &analysis.units[index];
            let Some(retry) = rust_syntax_only_retries.get(&progress.unit_id) else {
                continue;
            };
            if superseded_indices.contains(&index)
                || progress.status != "failed"
                || execution_unit_ids.get(index).is_some_and(Option::is_some)
            {
                continue;
            }
            let Some(hir_failure) = lock_failures(&unit_failures)
                .get(&progress.unit_id)
                .filter(|failure| !failure.security_violation)
                .and_then(|failure| RustHirFailure::from_worker_failure(failure.kind))
            else {
                continue;
            };
            let unit_id = progress.unit_id.clone();
            // The full-mode attempt stays staged aside until the retry
            // succeeds, so a failed retry reports exactly what it did before.
            let full_mode_attempt = RustFullModeAttempt {
                failure: lock_failures(&unit_failures).remove(&unit_id),
                detail: lock_failures(&analysis_unit_failures).remove(&unit_id),
                prefix: lock_failures(&deferred_failures).remove(&unit_id),
            };
            defer_rust_retry_failures.store(true, Ordering::Relaxed);
            let retried = observe_analysis_unit_slot(
                index,
                execute_analysis_units(
                    store,
                    &execution_context,
                    vec![retry.work_item(&unit_id, hir_failure.hir_mode())],
                    &mut consume,
                    &validate,
                ),
            )
            .await;
            defer_rust_retry_failures.store(false, Ordering::Relaxed);
            let retried_unit = match retried {
                Ok(retried) => {
                    if retried.stop_reason.is_some() {
                        analysis.stop_reason = retried.stop_reason;
                    }
                    retried.units.into_iter().next()
                }
                Err(error) => {
                    restore_rust_full_mode_attempt(
                        &unit_id,
                        full_mode_attempt,
                        &unit_failures,
                        &analysis_unit_failures,
                        &deferred_failures,
                    );
                    return Err(error);
                }
            };
            let succeeded = retried_unit
                .as_ref()
                .is_some_and(|unit| unit.status == "completed");
            if succeeded {
                // The retry's log replaced the one that explains the failure.
                if let Some(DeferredAnalysisFailure { output, .. }) = &full_mode_attempt.prefix
                    && !output.stderr.is_empty()
                {
                    store.save_adapter_log(
                        &scan_id,
                        AdapterKind::Rust.name(),
                        &output.stderr,
                        output.stderr_truncated,
                    )?;
                }
            } else {
                restore_rust_full_mode_attempt(
                    &unit_id,
                    full_mode_attempt,
                    &unit_failures,
                    &analysis_unit_failures,
                    &deferred_failures,
                );
            }
            let Some(retried_unit) = retried_unit else {
                continue;
            };
            let (severity, code, message) = rust_syntax_only_fallback_diagnostic(
                succeeded,
                hir_failure,
                config.scan.max_worker_memory_bytes,
                retried_unit.failure_reason.as_deref(),
            );
            add_core_diagnostic(store, &scan_id, severity, code, &message, &unit_id)?;
            if succeeded {
                let mut retried_unit = retried_unit;
                for (key, value) in [
                    ("rust_hir_mode", "syntax-only"),
                    (
                        "rust_hir_mode_reason",
                        hir_failure.worker_failure().as_str(),
                    ),
                ] {
                    retried_unit.loader.insert(key.to_owned(), value.to_owned());
                }
                rust_syntax_only_fallback_applied = true;
                analysis.units[index] = retried_unit;
            } else {
                // The restored full-mode output and failure describe this
                // unit, so its progress stays the full-mode attempt.
                analysis.units[index].loader.insert(
                    RUST_SYNTAX_ONLY_RETRY_LOADER_KEY.to_owned(),
                    "failed".to_owned(),
                );
            }
            publish_unit_progress(&analysis, index);
        }
        Ok(analysis)
    }
    .await;
    if rust_syntax_only_fallback_applied {
        // The degraded graph must not answer a later scan from the
        // whole-snapshot cache; the next attempt tries full HIR again.
        whole_snapshot_cache_allowed = false;
    }
    // Restore before propagating execution errors, including cancellation.
    defer_resource_prefixes.store(false, Ordering::Relaxed);
    defer_rust_full_mode_prefixes.store(false, Ordering::Relaxed);
    let mut analysis =
        restore_deferred_analysis_failures(execution, &deferred_failures, |unit_id, output| {
            consume(store, unit_id, UnitOutput::Read(output, None), None)
        })
        .inspect_err(|_| {
            if let Err(error) =
                ingest_held_results(store, &execution_context, &mut repeated, &mut ingest)
            {
                tracing::warn!(scan_id, %error, "results held back by a failed scan are lost");
            }
        })?;
    attach_plan_unknown_references(
        &mut analysis,
        &ledger_records,
        &superseded_indices,
        analysis_plan.as_ref(),
    );
    let python_output = match &python_work {
        Some((spec, _))
            if !cancellation.is_cancelled()
                && !failures.iter().any(|failure| failure.security_violation)
                && !lock_failures(&unit_failures)
                    .values()
                    .any(|failure| failure.security_violation) =>
        {
            let started = Instant::now();
            let output = execute_python_worker(
                spec,
                &root,
                &scan_id,
                &config.scan,
                &config.profiles,
                &initial_inventory.paths,
                &cancellation,
            )
            .await;
            Some((elapsed_ms(started), output))
        }
        _ => None,
    };
    if let (Some((_, record)), Some((_, output))) = (&python_work, &python_output) {
        let digest = digest_of(&output.events, output.error.is_none());
        if let Some(digest) = digest {
            let stored = store_result(repeated.as_ref(), &record.unit_id, &digest, &output.events);
            stored_results.extend(stored.map(|stored| (record.unit_id.clone(), stored)));
            results.insert(record.unit_id.clone(), digest);
        }
    }
    let repeated_snapshot = match &mut repeated {
        Some(scan) if !cancellation.is_cancelled() && scan.repeats_all(&results) => {
            let snapshot_id = scan.snapshot_id().to_owned();
            store
                .verify_repeated_snapshot(&scan_id, &snapshot_id, scan.take_seal_check())
                .inspect_err(|error| {
                    tracing::warn!(scan_id, %error, "the stored graph cannot be used again");
                })
                .ok()
        }
        _ => None,
    };
    let is_repeated = repeated_snapshot.is_some();
    let mut graph = ScanGraph::Staged;
    // What the Store took if it updated the stored graph.
    let mut updated = None;
    if let Some(snapshot) = repeated_snapshot {
        let logs = repeated.take().map(RepeatedScan::into_logs);
        for (adapter, (stderr, truncated)) in logs.into_iter().flatten() {
            store.save_adapter_log(&scan_id, adapter, &stderr, truncated)?;
        }
        graph = ScanGraph::Repeated(Box::new(snapshot));
    } else if !cancellation.is_cancelled() {
        let ingest_started = Instant::now();
        if let Some(scan) = &mut repeated {
            let python = python_work.as_ref().zip(python_output.as_ref()).map(
                |((_, record), (_, output))| PythonResult {
                    unit_id: &record.unit_id,
                    output,
                    digest: results.get(&record.unit_id),
                },
            );
            // If the copy is given up, the Store keeps none of the results.
            let mut taken = IngestedResults::default();
            let ingest = |store: &mut Store, output| {
                let output = bind_worker_output_to_profile_plan(output, &profile_plan)
                    .map_err(|rejection| rejection.error)?;
                ingest_unit_output(store, &scan_id, output, &mut taken, None)
            };
            let finished = scan
                .finish_copy(store, &scan_id, &cancellation, python, ingest)
                .await;
            if finished? {
                updated = Some(taken);
                repeated = None;
            }
        }
        while !cancellation.is_cancelled()
            && let Some((unit_id, output)) = repeated.as_mut().and_then(RepeatedScan::release_first)
        {
            ingest(store, &unit_id, output.read(&execution_context))?;
            // The caller notices a cancellation only while this future waits.
            tokio::task::yield_now().await;
        }
        ingest_ms += elapsed_ms(ingest_started);
    }
    let is_updated = updated.is_some();
    let mut ingested = updated.unwrap_or(ingested);
    // A cancelled scan stores none of what is still held back, nor what the
    // Python worker returned, which waits outside `repeated`.
    let drops_python = repeated.is_some() && cancellation.is_cancelled();
    if let Some(mut scan) = repeated.take() {
        scan.drop_copy_of_cancelled(store);
        let dropped = scan.into_unit_ids();
        for unit in &mut analysis.units {
            if dropped.contains(&unit.unit_id) {
                unit.status = "cancelled".into();
                unit.reused = false;
            }
        }
    }
    // Nothing is read from a checkpoint any more.
    drop(checkpoint_pruning);
    failures.extend(
        unit_failures
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .into_values(),
    );
    let analysis_unit_failures = analysis_unit_failures
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    note_rejected_results(
        &mut analysis.units,
        &analysis_unit_failures,
        &checkpoint_notes,
        checkpoints.as_deref(),
    );
    if let Some((spec, record)) = python_work {
        let mut progress = AnalysisUnitProgress {
            unit_id: record.unit_id.clone(),
            adapter: record.adapter.clone(),
            status: "cancelled".into(),
            reused: false,
            stage: record.stage.clone(),
            duration_ms: 0,
            protocol_events: 0,
            failure_reason: None,
            loader: BTreeMap::new(),
            diagnosis: None,
        };
        if let Some((run_ms, output)) = python_output {
            let ingest_started = Instant::now();
            if let Some(peak) = output.peak_memory_bytes {
                progress.loader.insert(
                    crate::analysis_execution::WORKER_PEAK_MEMORY_KEY.into(),
                    peak.to_string(),
                );
            }
            progress.protocol_events = output.events.len() as u64;
            protocol_event_count += progress.protocol_events;
            // Python は構文解析のみで、リポジトリ単位のチェックポイントを持たない。
            let completions = output
                .events
                .select(|name| matches!(name, "profile_completed" | "scan_completed"))
                .collect::<Vec<_>>();
            let mut diagnosis = crate::analysis_unit_diagnosis::diagnose_worker_events(
                &completions,
                &output.events,
                false,
            );
            diagnosis.checkpoint = "not-stored:no-checkpoint-key".into();
            progress.diagnosis = Some(diagnosis);
            let security = output.security_violation;
            let kind = output.failure_kind.unwrap_or(WorkerFailureKind::Other);
            // 任意の Python 解析だけが失敗した場合、途中までのイベントを保存しない。
            // 失敗した単位は進捗に残し、昇格する他言語の台帳とキャッシュから外す。
            let optional_failure = output.error.is_some()
                && !security
                && !strict
                && !cancellation.is_cancelled()
                && failures.is_empty()
                && analysis.units.iter().any(|unit| unit.status == "completed");
            // A failure of its own is reported as ever.
            let is_dropped = drops_python
                && !security
                && (output.error.is_none() || kind == WorkerFailureKind::Cancelled);
            let result = if is_updated {
                Ok(())
            } else if is_repeated || optional_failure || is_dropped {
                store.save_adapter_log(
                    &scan_id,
                    spec.adapter.name(),
                    &output.stderr,
                    output.stderr_truncated,
                )?;
                if is_repeated || is_dropped {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("python worker failed: {}", kind.as_str()))
                }
            } else {
                match bind_worker_output_to_profile_plan(output, &profile_plan) {
                    Ok(output) => ingest_unit_output(store, &scan_id, output, &mut ingested, None),
                    Err(binding) => {
                        store.save_adapter_log(
                            &scan_id,
                            spec.adapter.name(),
                            &binding.stderr,
                            binding.stderr_truncated,
                        )?;
                        Err(binding.error)
                    }
                }
            };
            ingest_ms += elapsed_ms(ingest_started);
            progress.duration_ms = run_ms + elapsed_ms(ingest_started);
            match result {
                Ok(()) if is_dropped => {}
                Ok(()) => progress.status = "completed".into(),
                Err(error) => {
                    let detail = format!("{error:#}");
                    progress.status = "failed".into();
                    progress.failure_reason = Some(analysis_unit_error_detail(&detail));
                    if optional_failure {
                        store.resplit_analysis_unit_ledger(
                            &scan_id,
                            std::slice::from_ref(&record),
                            &[],
                        )?;
                        superseded_indices.insert(analysis.units.len());
                        add_core_diagnostic(
                            store,
                            &scan_id,
                            "warning",
                            "python-worker-failed",
                            &detail,
                            "python-worker-failed",
                        )?;
                        whole_snapshot_cache_allowed = false;
                    } else {
                        failures.push(ScanFailure::with_classification(
                            RepositoryAdapter::Python,
                            detail,
                            kind,
                            security,
                        ));
                    }
                }
            }
        }
        ledger_records.push(record);
        analysis.units.push(progress);
        publish_progress(&analysis);
    }
    let ingest_started = Instant::now();
    let allow_semantic_join = failures.is_empty() && !cancellation.is_cancelled();
    if let Err(error) = finalize_analysis_unit_completions(
        store,
        &mut ingested.pending_unit_completions,
        &ingested.unit_file_paths,
        &ingested.file_coverage_ledgers,
        allow_semantic_join,
    ) {
        failures.push(ScanFailure::with_classification(
            AdapterKind::Go,
            format!("analysis-unit coverage finalization failed: {error:#}"),
            WorkerFailureKind::Other,
            false,
        ));
    }
    ingest_ms += elapsed_ms(ingest_started);
    // Superseded rows left the Store ledger with their re-split; only the
    // units still part of the attempt are terminalized.
    let mut terminal_ledger = ledger_records
        .into_iter()
        .zip(analysis.units.iter())
        .enumerate()
        .filter(|(index, _)| !superseded_indices.contains(index))
        .map(|(_, pair)| pair)
        .collect::<Vec<_>>();
    for (record, progress) in &mut terminal_ledger {
        record.status = match progress.status.as_str() {
            "completed" => "completed",
            "failed" => "failed",
            "cancelled" => "cancelled",
            _ => "unanalysed",
        }
        .to_owned();
        record.reused = progress.reused;
        // Keep the concrete ingestion/worker error after terminalization.
        // The progress category alone (for example, `ingestion-failed`) does
        // not explain why a checkpoint could not be accepted on retry.
        record.error = analysis_unit_failures
            .get(&progress.unit_id)
            .cloned()
            .or_else(|| progress.failure_reason.clone());
    }
    let terminal_ledger = terminal_ledger
        .into_iter()
        .map(|(record, _)| record)
        .collect::<Vec<_>>();
    let mut analysis_coverage = store.finalize_analysis_unit_ledger(&scan_id, &terminal_ledger)?;
    // A repeated graph has the diagnostics and the coverage that these steps add.
    if let ScanGraph::Repeated(snapshot) = &graph {
        analysis_coverage.semantic_complete_units = snapshot.semantic_complete_units;
    } else if analysis_coverage
        .reasons
        .iter()
        .any(|reason| reason == "analysis-unit-unknown-dependency")
    {
        store.mark_semantic_coverage_incomplete(&scan_id, "analysis-unit-unknown-dependency")?;
        add_core_diagnostic(
            store,
            &scan_id,
            "warning",
            "analysis-unit-unknown-dependency",
            "analysis completed with unresolved dependency context; semantic coverage is not complete",
            "analysis-unit-unknown-dependency",
        )?;
    }
    if !analysis_coverage.complete || !failures.is_empty() {
        graph.stage(store, &scan_id)?;
    }
    if !analysis_coverage.complete {
        let reason = analysis_coverage
            .reasons
            .first()
            .map(String::as_str)
            .unwrap_or("analysis-unit-incomplete");
        if failures.is_empty() {
            failures.push(ScanFailure::with_classification(
                AdapterKind::Go,
                format!("analysis unit coverage is incomplete: {reason}"),
                WorkerFailureKind::Other,
                false,
            ));
        }
        store.mark_coverage_incomplete(&scan_id, reason)?;
    }
    let worker_ms = elapsed_ms(worker_started);
    if cancellation.is_cancelled() {
        let mut outcome = cancel_scan(store, &scan_id)?;
        outcome.analysis = Some(analysis);
        outcome.analysis_coverage = Some(analysis_coverage);
        return Ok(outcome);
    }
    if profiling {
        // These validations run inside core_worker_execution. Report them as
        // nested phases so repeated input proofs can be distinguished from
        // worker runtime without changing the existing aggregate's meaning.
        for (phase, duration, count) in [
            (
                "core_unit_reuse_validation",
                &reuse_validation_ms,
                &reuse_validation_count,
            ),
            (
                "core_unit_checkpoint_validation",
                &checkpoint_validation_ms,
                &checkpoint_validation_count,
            ),
        ] {
            performance_phases.push(ScanPhasePerformance {
                phase: phase.into(),
                duration_ms: duration.load(Ordering::Relaxed),
                items: count.load(Ordering::Relaxed),
                bytes: 0,
            });
        }
        performance_phases.push(ScanPhasePerformance {
            phase: "core_scan_setup".into(),
            duration_ms: setup_ms,
            items: unit_count as u64,
            bytes: 0,
        });
        performance_phases.push(ScanPhasePerformance {
            phase: "core_worker_execution".into(),
            duration_ms: worker_ms.saturating_sub(ingest_ms),
            items: unit_count as u64,
            bytes: 0,
        });
        let protocol_bytes = performance_phases
            .iter()
            .filter(|phase| phase.phase.ends_with("_protocol_write"))
            .fold(0_u64, |total, phase| total.saturating_add(phase.bytes));
        performance_phases.push(ScanPhasePerformance {
            phase: "core_protocol_ingest".into(),
            duration_ms: ingest_ms,
            items: protocol_event_count,
            bytes: protocol_bytes,
        });
    }
    failures.sort_by_key(|failure| (failure.adapter, failure.kind));
    for failure in &failures {
        let identity = failure.stable_identity();
        let message = failure.diagnostic_message();
        add_core_diagnostic(
            store,
            &scan_id,
            "error",
            if failure.security_violation {
                "security-policy"
            } else {
                "worker-failure"
            },
            &message,
            &identity,
        )?;
    }

    if failures.is_empty()
        && matches!(graph, ScanGraph::Staged)
        && !store.has_final_coverage(&scan_id)?
    {
        ingest_empty_coverage(store, &scan_id)?;
    }

    if !failures.is_empty() {
        let summary = failures
            .iter()
            .map(|failure| format!("{}: {}", failure.adapter.name(), failure.detail))
            .collect::<Vec<_>>()
            .join("; ");
        let failure_reasons = failures
            .iter()
            .map(ScanFailure::stable_identity)
            .collect::<BTreeSet<_>>();
        for reason in failure_reasons {
            store.mark_coverage_incomplete(&scan_id, &reason)?;
        }
        let security_violation = failures.iter().any(|failure| failure.security_violation);
        let mut outcome = finish_non_promoted_scan(
            store,
            &scan_id,
            if security_violation {
                "security_failed"
            } else {
                "partial"
            },
            Some(&summary),
            if security_violation { 4 } else { 3 },
            &cancellation,
        )?;
        outcome.analysis = Some(analysis);
        outcome.analysis_coverage = Some(analysis_coverage);
        return Ok(outcome);
    }

    let postflight_inventory = if cache_plan.is_some() && cache_workers.is_some() {
        Some(fingerprint_inventory_fresh(
            &root,
            checkpoint_store_path.as_deref(),
        ))
    } else {
        None
    };
    if let Some(proof) = analysis_input_proof.as_ref() {
        let proof_unchanged = match postflight_inventory.as_ref() {
            Some(Ok(inventory)) => inventory.all == proof.expected_content_digest(),
            _ => proof.matches_postflight(&root, checkpoint_store_path.as_deref()),
        };
        if !proof_unchanged || !proof.reused_go_modules_still_match() {
            let mut outcome =
                finish_changed_input_scan(store, &scan_id, &mut graph, &cancellation)?;
            outcome.analysis = Some(analysis);
            outcome.analysis_coverage = Some(analysis_coverage);
            return Ok(outcome);
        }
    }
    if let Some(expected) = analysis_plan.as_ref() {
        let plan_already_verified = plan_matches_preflight_inventory
            && cache_plan.as_ref().is_some_and(|expected_cache| {
                postflight_inventory.as_ref().is_some_and(|observed| {
                    observed.as_ref().is_ok_and(|inventory| {
                        expected_cache.syntax.dimensions.get("file_content") == Some(&inventory.all)
                            && expected_cache.manifests_digest == inventory.manifests
                    })
                })
            });
        if !plan_already_verified
            && !plan_analysis_units(&root, config, checkpoint_store_path.as_deref())
                .is_ok_and(|observed| observed.input_digest == expected.input_digest)
        {
            let mut outcome =
                finish_changed_input_scan(store, &scan_id, &mut graph, &cancellation)?;
            outcome.analysis = Some(analysis);
            outcome.analysis_coverage = Some(analysis_coverage);
            return Ok(outcome);
        }
    }
    let observed_profile_plan = match plan_repository_profiles(&root, config, None) {
        Ok(preview) if preview.plan.plan_id == profile_plan.plan_id => preview.plan,
        _ => {
            graph.stage(store, &scan_id)?;
            record_cache_rejection(
                store,
                &scan_id,
                "profile-planning-input-changed-during-scan",
            )?;
            add_core_diagnostic(
                store,
                &scan_id,
                "error",
                "profile-planning-input-changed",
                "profile planning input changed while the scan was running",
                "profile-planning-input-changed",
            )?;
            store
                .mark_coverage_incomplete(&scan_id, "profile-planning-input-changed-during-scan")?;
            let mut outcome = finish_non_promoted_scan(
                store,
                &scan_id,
                "partial",
                Some("profile planning input changed during scan"),
                3,
                &cancellation,
            )?;
            outcome.analysis = Some(analysis);
            outcome.analysis_coverage = Some(analysis_coverage);
            return Ok(outcome);
        }
    };
    if let (Some(expected), Some(workers)) = (cache_plan.take(), cache_workers.as_deref()) {
        let preparation = match postflight_inventory {
            Some(Ok(inventory)) => prepare_scan_cache_from_inventory(
                &tool_fingerprints,
                ToolOutputCheck::Rerun,
                &root,
                config,
                workers,
                &observed_profile_plan.plan_id,
                inventory,
            ),
            Some(Err(rejection)) => ScanCachePreparation::Rejected(rejection),
            None => {
                prepare_scan_cache_with(
                    &tool_fingerprints,
                    ToolOutputCheck::Rerun,
                    &root,
                    config,
                    workers,
                    store.database_path().as_deref(),
                    &observed_profile_plan.plan_id,
                    None,
                    false,
                )
                .0
            }
        };
        match preparation
            .with_python(python.as_ref(), &tool_fingerprints, &root, &cancellation)
            .await
        {
            ScanCachePreparation::Ready(observed)
                if observed.syntax == expected.syntax
                    && observed.semantic == expected.semantic
                    && observed.semantic_reject_reason == expected.semantic_reject_reason =>
            {
                cache_plan = Some(expected);
            }
            _ => {
                record_cache_rejection(store, &scan_id, "input-or-toolchain-changed-during-scan")?;
                let mut outcome =
                    finish_changed_input_scan(store, &scan_id, &mut graph, &cancellation)?;
                outcome.analysis = Some(analysis);
                outcome.analysis_coverage = Some(analysis_coverage);
                return Ok(outcome);
            }
        }
    }

    if cancellation.is_cancelled() {
        let mut outcome = cancel_scan(store, &scan_id)?;
        outcome.analysis = Some(analysis);
        outcome.analysis_coverage = Some(analysis_coverage);
        return Ok(outcome);
    }

    let promotion_started = Instant::now();
    // A source-batch scan must replay its unit ledger on every attempt. The
    // whole-snapshot cache cannot serve it, so retain the input checks above
    // without serializing and storing an unused snapshot cache payload.
    let reusable_snapshot_cache = cache_plan.as_ref().filter(|_| whole_snapshot_cache_allowed);
    let repeated_outcome = match &graph {
        ScanGraph::Repeated(snapshot) => complete_repeated_scan(
            store,
            &scan_id,
            snapshot,
            strict,
            config,
            reusable_snapshot_cache,
            &cancellation,
        )?,
        ScanGraph::Staged => None,
    };
    let mut outcome = match repeated_outcome {
        Some(outcome) => outcome,
        None => {
            graph.stage(store, &scan_id)?;
            complete_scan_with_mode(
                store,
                &scan_id,
                strict,
                config,
                reusable_snapshot_cache,
                &cancellation,
                promotion,
            )?
        }
    };
    let notes_changed = known_checkpoints.is_some_and(|known| known.notes != checkpoint_notes)
        || stored_results_before.is_some_and(|before| before != stored_results);
    if outcome.status == "completed"
        && (matches!(graph, ScanGraph::Staged) || notes_changed)
        && results.len() == unit_count
        && let (Some(inputs), Some(checkpoints)) = (scan_inputs, &checkpoints)
        && let Err(error) = store
            .snapshot_id_for_source("scan", &scan_id)
            .and_then(|snapshot_id| snapshot_id.context("the scan has no snapshot"))
            .and_then(|id| {
                repeated_scan::write_record(
                    checkpoints,
                    inputs,
                    id,
                    results,
                    checkpoint_notes,
                    stored_results,
                )
            })
    {
        tracing::warn!(scan_id, %error, "the results of the scan could not be noted");
    }
    outcome.analysis = Some(analysis);
    outcome.analysis_coverage = Some(analysis_coverage);
    if profiling {
        performance_phases.push(ScanPhasePerformance {
            phase: "store_validation_promotion".into(),
            duration_ms: elapsed_ms(promotion_started),
            items: outcome.coverage.dependency_sites,
            bytes: store
                .database_path()
                .and_then(|path| std::fs::metadata(path).ok())
                .map(|metadata| metadata.len())
                .unwrap_or_default(),
        });
        outcome.performance = Some(ScanPerformance {
            phases: performance_phases,
        });
    }
    Ok(outcome)
}

/// Where the graph of a scan is once its units have returned.
enum ScanGraph {
    /// In the rows of the scan.
    Staged,
    /// In a stored snapshot. The scan has no rows of its own.
    Repeated(Box<RepeatedSnapshot>),
}

impl ScanGraph {
    /// Gives the scan rows of its own, which a partial attempt keeps. Every way
    /// to end an attempt but completing or cancelling it starts with this.
    fn stage(&mut self, store: &mut Store, scan_id: &str) -> Result<()> {
        match std::mem::replace(self, Self::Staged) {
            Self::Staged => Ok(()),
            Self::Repeated(snapshot) => store.restore_repeated_graph(scan_id, &snapshot),
        }
    }
}

/// Hands the Store the results held back by a scan that turned out to differ
/// from the one before, until the scan is cancelled.
fn ingest_held_results(
    store: &mut Store,
    context: &AnalysisExecutionContext<'_>,
    repeated: &mut Option<RepeatedScan>,
    ingest: &mut impl FnMut(&mut Store, &str, WorkerOutput) -> Result<bool>,
) -> Result<()> {
    if let Some(scan) = repeated {
        scan.drop_copy(store)?;
    }
    while !context.cancellation.is_cancelled() {
        let Some((unit_id, output)) = repeated.as_mut().and_then(RepeatedScan::release_first)
        else {
            *repeated = None;
            break;
        };
        ingest(store, &unit_id, output.read(context))?;
    }
    Ok(())
}

/// Has the units fail whose results the Store did not accept. A result that was
/// held back counted as accepted until then, so its checkpoint may be stored; the
/// next scan has to run the unit again instead.
fn note_rejected_results(
    units: &mut [AnalysisUnitProgress],
    failures: &BTreeMap<String, String>,
    checkpoint_notes: &CheckpointNotes,
    checkpoints: Option<&UnitCheckpointStore>,
) {
    let rejected = units
        .iter_mut()
        .filter(|unit| unit.status == "completed" && failures.contains_key(&unit.unit_id));
    for unit in rejected {
        unit.status = "failed".into();
        unit.failure_reason = Some("ingestion-failed".into());
        unit.reused = false;
        let Some(checkpoint) = checkpoint_notes.get(&unit.unit_id) else {
            continue;
        };
        if let Some(diagnosis) = &mut unit.diagnosis {
            diagnosis.checkpoint = "not-stored:ingestion-failed".into();
        }
        if let Some(checkpoints) = checkpoints
            && let Err(error) = checkpoints.invalidate(&checkpoint.events.key)
        {
            let unit_id = &unit.unit_id;
            tracing::warn!(unit_id, %error, "a rejected checkpoint could not be removed");
        }
    }
}

fn finish_changed_input_scan(
    store: &mut Store,
    scan_id: &str,
    graph: &mut ScanGraph,
    cancellation: &CancellationToken,
) -> Result<ScanOutcome> {
    graph.stage(store, scan_id)?;
    add_core_diagnostic(
        store,
        scan_id,
        "error",
        "analysis-input-changed",
        "analysis input changed while units were running; retry to produce a consistent snapshot",
        "analysis-input-changed-during-scan",
    )?;
    store.mark_coverage_incomplete(scan_id, "analysis-input-changed-during-scan")?;
    finish_non_promoted_scan(
        store,
        scan_id,
        "partial",
        Some("analysis input changed during scan"),
        3,
        cancellation,
    )
}

fn scan_profile_enabled() -> bool {
    std::env::var("DEPGRAPH_SCAN_PROFILE").as_deref() == Ok("1")
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

fn worker_phase_performance(output: &WorkerOutput) -> Vec<ScanPhasePerformance> {
    output
        .stderr
        .lines()
        .filter_map(|line| {
            let fields = line.strip_prefix("depgraph-progress ")?.split_whitespace();
            let mut phase = None;
            let mut completed = false;
            let mut duration_ms = None;
            let mut items = 0;
            let mut bytes = 0;
            for field in fields {
                let (key, value) = field.split_once('=')?;
                match key {
                    "phase" => phase = Some(value.to_owned()),
                    "status" => completed = value == "completed",
                    "duration_ms" => duration_ms = value.parse().ok(),
                    "items" | "source_files" => items = value.parse().unwrap_or_default(),
                    "bytes" => bytes = value.parse().unwrap_or_default(),
                    _ => {}
                }
            }
            (completed && phase.is_some() && duration_ms.is_some()).then(|| ScanPhasePerformance {
                phase: phase.expect("checked"),
                duration_ms: duration_ms.expect("checked"),
                items,
                bytes,
            })
        })
        .collect()
}

#[cfg(test)]
fn bind_worker_outputs_to_profile_plan(
    outputs: Vec<WorkerOutput>,
    plan: &DefaultProfileSelectionPlan,
    failures: &mut Vec<ScanFailure>,
) -> Vec<WorkerOutput> {
    outputs
        .into_iter()
        .filter_map(|output| {
            let adapter = output.adapter;
            let security_violation = output.security_violation;
            match bind_worker_output_to_profile_plan(output, plan) {
                Ok(output) => Some(output),
                Err(rejection) => {
                    failures.push(ScanFailure::with_classification(
                        adapter,
                        format!("worker profile-plan binding failed: {:#}", rejection.error),
                        WorkerFailureKind::MalformedProtocol,
                        security_violation,
                    ));
                    None
                }
            }
        })
        .collect()
}

/// A profile-plan binding failure that keeps the rejected worker's retained
/// stderr available for adapter-log persistence.
struct WorkerBindingRejection {
    error: anyhow::Error,
    stderr: String,
    stderr_truncated: bool,
}

fn bind_worker_output_to_profile_plan<A>(
    mut output: WorkerOutput<A>,
    plan: &DefaultProfileSelectionPlan,
) -> std::result::Result<WorkerOutput<A>, WorkerBindingRejection> {
    match bind_worker_output_to_profile_plan_inner(&mut output, plan) {
        Ok(()) => Ok(output),
        Err(error) => Err(WorkerBindingRejection {
            error,
            stderr: output.stderr,
            stderr_truncated: output.stderr_truncated,
        }),
    }
}

fn bind_worker_output_to_profile_plan_inner<A>(
    output: &mut WorkerOutput<A>,
    plan: &DefaultProfileSelectionPlan,
) -> Result<()> {
    validate_profile_selection_plan(plan)?;
    let selected_profile_ids = plan
        .selected
        .iter()
        .map(|entry| Value::String(entry.profile_id.clone()))
        .collect::<Vec<_>>();
    let selection_mode = match plan.selection_mode {
        ProfileSelectionMode::Automatic => "automatic",
        ProfileSelectionMode::Explicit => "explicit",
    };
    output.events.update_named("profile_declared", |event| {
        let profile = event
            .get_mut("profile")
            .and_then(Value::as_object_mut)
            .context("validated worker profile declaration is not an object")?;
        let properties = profile.entry("properties").or_insert(Value::Null);
        if properties.is_null() {
            *properties = json!({});
        }
        let properties = properties
            .as_object_mut()
            .context("validated worker profile properties are not an object")?;
        for (key, value) in [
            (
                "profile_selection_plan_id",
                Value::String(plan.plan_id.clone()),
            ),
            (
                "profile_selection_input_digest",
                Value::String(plan.input_digest.clone()),
            ),
            (
                "profile_selection_mode",
                Value::String(selection_mode.to_owned()),
            ),
            (
                "profile_selection_selected_profile_ids",
                Value::Array(selected_profile_ids.clone()),
            ),
            (
                "profile_selection_complete",
                Value::Bool(plan.summary.selection_complete),
            ),
        ] {
            if properties.insert(key.to_owned(), value).is_some() {
                anyhow::bail!("worker profile collides with reserved profile-selection metadata");
            }
        }
        Ok(())
    })
}

pub(crate) fn cancel_scan(store: &mut Store, scan_id: &str) -> Result<ScanOutcome> {
    store.finish_scan(scan_id, "cancelled", Some("scan cancelled"), false)?;
    snapshot_outcome(store, scan_id, 3)
}

fn scan_attempt_id(operation_id: &str) -> String {
    let owner_digest = Sha256::digest(operation_id.as_bytes());
    format!("scan-attempt:{owner_digest:x}:{}", Uuid::new_v4().simple())
}

fn promote_validated_scan_cache_hit_if_active(
    store: &mut Store,
    scan_id: &str,
    root: &Path,
    plan: &ScanCachePlan,
    hit: &ValidatedScanCacheHit,
    cancellation: &CancellationToken,
) -> Option<Result<()>> {
    cancellation.run_if_active(|| {
        store.promote_validated_scan_cache_hit_with_precommit(scan_id, hit, || {
            validate_scan_cache_hit_inputs(root, plan).map_err(anyhow::Error::new)
        })
    })
}

pub(crate) fn complete_scan(
    store: &mut Store,
    scan_id: &str,
    strict: bool,
    config: &Config,
    cache_plan: Option<&ScanCachePlan>,
    cancellation: &CancellationToken,
) -> Result<ScanOutcome> {
    let mut pending_promotion = None;
    let mut promotion = ScanPromotionContext {
        mode: ScanPromotionMode::Immediate,
        pending: &mut pending_promotion,
        operation_id: None,
        operation_identity: None,
    };
    let outcome = complete_scan_with_mode(
        store,
        scan_id,
        strict,
        config,
        cache_plan,
        cancellation,
        &mut promotion,
    )?;
    debug_assert!(pending_promotion.is_none());
    Ok(outcome)
}

fn complete_scan_with_mode(
    store: &mut Store,
    scan_id: &str,
    strict: bool,
    config: &Config,
    cache_plan: Option<&ScanCachePlan>,
    cancellation: &CancellationToken,
    promotion: &mut ScanPromotionContext<'_, '_>,
) -> Result<ScanOutcome> {
    if cancellation.is_cancelled() {
        return cancel_scan(store, scan_id);
    }
    let fails_strict =
        |coverage: &CoverageRecord| strict && violates_strict_policy(coverage, config);
    let validation =
        match store.validate_scan_for_promotion(scan_id, |coverage| !fails_strict(coverage)) {
            Ok(validation) => validation,
            Err(error) => {
                add_core_diagnostic(
                    store,
                    scan_id,
                    "error",
                    "graph-validation-failed",
                    &format!("{error:#}"),
                    "graph-validation-failed",
                )?;
                return finish_non_promoted_scan(
                    store,
                    scan_id,
                    "failed",
                    Some(&error.to_string()),
                    3,
                    cancellation,
                );
            }
        };

    let summary = store.load_validated_scan_summary(&validation)?;
    let coverage = &summary.coverage;
    let rust_hir_backend_failure = has_rust_hir_backend_failure(coverage);
    if fails_strict(coverage) {
        let message = format!(
            "strict policy failed: unresolved={} (max {}), skipped={} (max {}), unsupported={} (max {}), rust_hir_backend_failure={rust_hir_backend_failure}",
            coverage.unresolved,
            config.strict.max_unresolved,
            coverage.files_skipped,
            config.strict.max_skipped,
            coverage.unsupported_syntax,
            config.strict.max_unsupported_syntax
        );
        add_core_diagnostic(
            store,
            scan_id,
            "error",
            "strict-policy",
            &message,
            "strict-policy",
        )?;
        return finish_non_promoted_scan(
            store,
            scan_id,
            "policy_failed",
            Some(&message),
            1,
            cancellation,
        );
    }

    let policy = if config.policy.rules.is_empty() {
        None
    } else {
        let snapshot = store.load_snapshot(scan_id)?;
        let snapshot_id = store.prospective_scan_snapshot_id(scan_id)?;
        match evaluate_policy_cancellable(
            snapshot_id,
            &snapshot,
            PolicyEvaluationPlan::with_unevaluated_references(&config.policy),
            MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
            || cancellation.is_cancelled(),
        ) {
            Ok(result) => Some(result),
            Err(error) if is_policy_evaluation_cancelled(&error) || cancellation.is_cancelled() => {
                return cancel_scan(store, scan_id);
            }
            Err(error) => {
                let message = format!("architecture policy evaluation failed: {error:#}");
                add_core_diagnostic(
                    store,
                    scan_id,
                    "error",
                    "architecture-policy-config",
                    &message,
                    "architecture-policy-config",
                )?;
                let Some(completion) = cancellation
                    .run_if_active(|| store.finish_scan(scan_id, "failed", Some(&message), false))
                else {
                    return cancel_scan(store, scan_id);
                };
                completion?;
                return Err(error.context("architecture policy evaluation failed"));
            }
        }
    };
    if let Some(result) = policy.as_ref().filter(|result| result.exit_code == 1) {
        let message = format!(
            "architecture policy failed: errors={}, warnings={}, suppressed={}",
            result.summary.errors, result.summary.warnings, result.summary.suppressed
        );
        add_core_diagnostic(
            store,
            scan_id,
            "error",
            "architecture-policy",
            &message,
            "architecture-policy",
        )?;
        let mut outcome = finish_non_promoted_scan(
            store,
            scan_id,
            "policy_failed",
            Some(&message),
            1,
            cancellation,
        )?;
        outcome.policy = policy;
        return Ok(outcome);
    }

    // Load everything required for the successful outcome before promotion. Once
    // finish_scan promotes the graph, optional cache maintenance must not turn an
    // already-visible completed snapshot into a retryable daemon failure.
    let mut outcome = ScanOutcome {
        scan_id: scan_id.to_owned(),
        status: "completed".to_owned(),
        exit_code: 0,
        error: None,
        coverage: summary.coverage,
        diagnostics: summary.diagnostics,
        cache_events: store.cache_events_for_scan(scan_id)?,
        policy,
        performance: None,
        analysis: None,
        analysis_coverage: None,
    };

    if promotion.mode == ScanPromotionMode::Deferred {
        *promotion.pending = Some(PendingScanPromotion {
            validation,
            cache_plan: cache_plan.cloned(),
            store_config: config.store.clone(),
        });
        return Ok(outcome);
    }

    let Some(promotion) =
        cancellation.run_if_active(|| store.finish_validated_scan(validation, true))
    else {
        return cancel_scan(store, scan_id);
    };
    let completed = promotion?;
    maintain_store_after_promotion(store, &mut outcome, &completed, cache_plan, &config.store);
    Ok(outcome)
}

/// Completes a scan with the stored graph that it repeats. `None` when it needs
/// rows of its own: it fails a strict policy, was cancelled, or another
/// snapshot has become the current one.
fn complete_repeated_scan(
    store: &mut Store,
    scan_id: &str,
    snapshot: &RepeatedSnapshot,
    strict: bool,
    config: &Config,
    cache_plan: Option<&ScanCachePlan>,
    cancellation: &CancellationToken,
) -> Result<Option<ScanOutcome>> {
    if strict && violates_strict_policy(&snapshot.coverage, config) {
        return Ok(None);
    }
    let Some(completed) =
        cancellation.run_if_active(|| store.finish_repeated_scan(scan_id, snapshot))
    else {
        return cancel_scan(store, scan_id).map(Some);
    };
    let Some(completed) = completed? else {
        return Ok(None);
    };
    let mut outcome = ScanOutcome {
        scan_id: scan_id.to_owned(),
        status: "completed".to_owned(),
        exit_code: 0,
        error: None,
        coverage: snapshot.coverage.clone(),
        diagnostics: snapshot.diagnostics.clone(),
        cache_events: Vec::new(),
        policy: None,
        performance: None,
        analysis: None,
        analysis_coverage: None,
    };
    maintain_store_after_promotion(store, &mut outcome, &completed, cache_plan, &config.store);
    Ok(Some(outcome))
}

/// Fills the caches and removes old snapshots once the graph of the scan is
/// current. What fails here is only logged: the graph is already visible.
fn maintain_store_after_promotion(
    store: &mut Store,
    outcome: &mut ScanOutcome,
    completed: &CompletedScanSnapshot,
    cache_plan: Option<&ScanCachePlan>,
    store_config: &StoreConfig,
) {
    if let Some(plan) = cache_plan
        && let Err(error) = store_completed_scan_cache(store, plan, completed)
    {
        tracing::warn!(
            scan_id = outcome.scan_id,
            error = %error,
            "completed scan cache population failed"
        );
    }
    apply_auto_store_retention(store, store_config, &outcome.scan_id);
    match store.cache_events_for_scan(&outcome.scan_id) {
        Ok(cache_events) => outcome.cache_events = cache_events,
        Err(error) => tracing::warn!(
            scan_id = outcome.scan_id,
            error = %error,
            "failed to refresh cache events for completed scan outcome"
        ),
    }
}

fn finish_non_promoted_scan(
    store: &mut Store,
    scan_id: &str,
    status: &str,
    error: Option<&str>,
    exit_code: u8,
    cancellation: &CancellationToken,
) -> Result<ScanOutcome> {
    let Some(completion) =
        cancellation.run_if_active(|| store.finish_scan(scan_id, status, error, false))
    else {
        return cancel_scan(store, scan_id);
    };
    completion?;
    snapshot_outcome(store, scan_id, exit_code)
}

fn store_completed_scan_cache(
    store: &mut Store,
    plan: &ScanCachePlan,
    completed: &depgraph_store::CompletedScanSnapshot,
) -> Result<()> {
    let _ = store.store_completed_scan_snapshot_caches(
        &plan.syntax,
        plan.semantic.as_ref(),
        completed,
    )?;
    Ok(())
}

fn apply_auto_store_retention(store: &mut Store, store_config: &StoreConfig, scan_id: &str) {
    if !store_config.auto_prune_on_scan {
        return;
    }
    let vacuum = if store_config.auto_vacuum_freelist_percent == 0 {
        depgraph_store::RetentionVacuumMode::None
    } else {
        depgraph_store::RetentionVacuumMode::Auto {
            min_freelist_percent: store_config.auto_vacuum_freelist_percent,
        }
    };
    let options = depgraph_store::SnapshotRetentionOptions {
        keep_recent_anonymous: store_config.retain_anonymous_snapshots,
        // Keep unreferenced terminal/cancelled scan attempts during scan auto-retention
        // so durable operation runners and diagnostics can inspect prior attempts;
        // explicit `store prune` collects them.
        prune_unreferenced_attempts: false,
        // Preserve user-imported runtime observation sessions unless explicitly
        // requested via `depgraph store prune --include-runtime`.
        include_runtime_sessions: false,
        dry_run: false,
        vacuum,
    };
    match store.prune_anonymous_snapshots(options) {
        Ok(report) => {
            if let Some(vacuum_error) = report.vacuum_error.as_deref() {
                tracing::warn!(
                    scan_id,
                    snapshots_deleted = report.snapshots_deleted,
                    vacuum_error,
                    "completed scan retention cleanup succeeded but SQLite vacuum failed"
                );
            } else if report.snapshots_deleted > 0 || report.vacuum_executed != "none" {
                tracing::info!(
                    scan_id,
                    snapshots_deleted = report.snapshots_deleted,
                    scans_deleted = report.scans_deleted,
                    vacuum_executed = %report.vacuum_executed,
                    "completed scan retention cleanup"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                scan_id,
                error = format!("{error:#}"),
                "completed scan retention cleanup failed"
            );
        }
    }
}

fn record_cache_rejection(store: &Store, scan_id: &str, reason: &str) -> Result<()> {
    for layer in [CacheLayer::Syntax, CacheLayer::Semantic] {
        store.record_cache_event(Some(scan_id), None, layer, None, "reject", reason)?;
    }
    Ok(())
}

fn record_cache_preparation_rejection(
    store: &mut Store,
    scan_id: &str,
    rejection: &CacheRejection,
) -> Result<()> {
    record_cache_rejection(store, scan_id, rejection.reason)?;
    if let Some(path) = rejection.path.as_deref() {
        add_core_diagnostic_at_path(
            store,
            scan_id,
            "warning",
            "cache-input-rejected",
            &format!("scan cache input was rejected: {}", rejection.reason),
            &format!("{}:{path}", rejection.reason),
            path,
        )?;
    }
    Ok(())
}

pub(crate) fn git_source_revision(root: &Path) -> Option<String> {
    let git = resolve_safe_executable("git", root).ok()?;
    let output = std::process::Command::new(git)
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let revision = std::str::from_utf8(&output.stdout).ok()?.trim();
    if !(40..=64).contains(&revision.len())
        || !revision.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(revision.to_ascii_lowercase())
}

#[cfg(test)]
fn task_adapter(task_adapters: &mut BTreeMap<Id, AdapterKind>, task_id: Id) -> AdapterKind {
    task_adapters
        .remove(&task_id)
        .expect("every spawned worker task must have a registered adapter")
}

#[cfg(test)]
fn classify_worker_task_failure(error: &JoinError) -> WorkerFailureKind {
    if error.is_panic() {
        WorkerFailureKind::TaskPanic
    } else if error.is_cancelled() {
        WorkerFailureKind::Cancelled
    } else {
        WorkerFailureKind::Other
    }
}

/// Explains a syntax-only Rust retry. Success is a warning, because the
/// snapshot is published without HIR imports, types, and calls; failure is
/// informational, because the `worker-failure` diagnostic already reports it.
fn rust_syntax_only_fallback_diagnostic(
    succeeded: bool,
    hir_failure: RustHirFailure,
    memory_budget_bytes: u64,
    retry_failure: Option<&str>,
) -> (&'static str, &'static str, String) {
    let (cause, remediation) = match hir_failure {
        RustHirFailure::MemoryLimit => (
            format!("exceeded the {memory_budget_bytes}-byte worker memory budget"),
            "raise [scan] max_worker_memory_bytes in .depgraph.toml to restore HIR analysis",
        ),
        RustHirFailure::Crash => (
            "ended abnormally".to_owned(),
            "report the crash to depgraph with the Rust code that it analyzes",
        ),
    };
    if succeeded {
        return (
            "warning",
            RUST_SYNTAX_ONLY_FALLBACK_DIAGNOSTIC,
            format!(
                "rust worker {cause}, so the Rust graph was rebuilt in syntax-only mode without rust-analyzer HIR imports, types, or calls; {remediation}"
            ),
        );
    }
    (
        "info",
        RUST_SYNTAX_ONLY_FALLBACK_FAILED_DIAGNOSTIC,
        format!(
            "rust worker {cause} and its syntax-only retry also failed ({}); {remediation}",
            retry_failure.unwrap_or("unknown")
        ),
    )
}

fn has_rust_hir_backend_failure(coverage: &CoverageRecord) -> bool {
    coverage
        .reasons
        .iter()
        .any(|reason| reason == "rust-hir-backend-failure")
}

fn violates_strict_policy(coverage: &CoverageRecord, config: &Config) -> bool {
    coverage.unresolved > config.strict.max_unresolved
        || coverage.files_skipped > config.strict.max_skipped
        || coverage.unsupported_syntax > config.strict.max_unsupported_syntax
        || has_rust_hir_backend_failure(coverage)
        || RustHirFailure::ALL.iter().any(|failure| {
            coverage
                .reasons
                .iter()
                .any(|reason| reason == failure.coverage_reason())
        })
}

#[derive(Clone, Debug)]
struct FileCoverageLedger {
    discovered_sites: u64,
    emitted_sites: u64,
    skipped_sites: u64,
    skipped: bool,
    reason: Option<String>,
}

impl FileCoverageLedger {
    fn from_event(event: &Value) -> Result<(String, Self)> {
        let path = event
            .get("path")
            .and_then(Value::as_str)
            .context("file coverage event is missing path")?
            .to_owned();
        let ledger = Self {
            discovered_sites: event
                .get("discovered_sites")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            emitted_sites: event
                .get("emitted_sites")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            skipped_sites: event
                .get("skipped_sites")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            skipped: event
                .get("skipped")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            reason: event
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        };
        Ok((path, ledger))
    }

    fn merge(&self, other: &Self) -> Result<Self> {
        let reason = match (&self.reason, &other.reason) {
            (Some(left), Some(right)) => Some(left.min(right).to_owned()),
            (Some(reason), None) | (None, Some(reason)) => Some(reason.clone()),
            (None, None) => None,
        };
        Ok(Self {
            discovered_sites: self
                .discovered_sites
                .checked_add(other.discovered_sites)
                .context("file coverage discovered-site ledger overflowed")?,
            emitted_sites: self
                .emitted_sites
                .checked_add(other.emitted_sites)
                .context("file coverage emitted-site ledger overflowed")?,
            skipped_sites: self
                .skipped_sites
                .checked_add(other.skipped_sites)
                .context("file coverage skipped-site ledger overflowed")?,
            skipped: self.skipped || other.skipped,
            reason,
        })
    }

    fn write_to_event(&self, event: &mut Value) -> Result<()> {
        let object = event
            .as_object_mut()
            .context("file coverage event is not an object")?;
        object.insert("discovered_sites".into(), json!(self.discovered_sites));
        object.insert("emitted_sites".into(), json!(self.emitted_sites));
        object.insert("skipped_sites".into(), json!(self.skipped_sites));
        object.insert("skipped".into(), json!(self.skipped));
        match &self.reason {
            Some(reason) => {
                object.insert("reason".into(), Value::String(reason.clone()));
            }
            None => {
                object.remove("reason");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn merge_file_coverage_events(
    events: &mut [Value],
    adapter: AdapterKind,
    ledgers: &mut BTreeMap<(String, String), FileCoverageLedger>,
) -> Result<()> {
    merge_file_coverage_events_with_unit_paths(events, adapter, ledgers, None)
}

/// What the ingestion of the next result has to know of those before it.
#[derive(Default)]
struct IngestedResults {
    global_upserts: BTreeMap<(String, String), [u8; 32]>,
    file_coverage_ledgers: BTreeMap<(String, String), FileCoverageLedger>,
    unit_file_paths: AnalysisUnitFilePaths,
    pending_unit_completions: PendingAnalysisUnitCompletions,
}

type AnalysisUnitFilePaths = BTreeMap<(AdapterKind, String), BTreeSet<String>>;
type PendingAnalysisUnitCompletions = BTreeMap<(AdapterKind, String, String), Vec<Value>>;
type FileCoverageStageDelta = (
    BTreeMap<(String, String), FileCoverageLedger>,
    AnalysisUnitFilePaths,
);

#[cfg(test)]
fn merge_file_coverage_events_with_unit_paths(
    events: &mut [Value],
    adapter: AdapterKind,
    ledgers: &mut BTreeMap<(String, String), FileCoverageLedger>,
    unit_file_paths: Option<&mut AnalysisUnitFilePaths>,
) -> Result<()> {
    let (ledger_delta, unit_file_path_delta) =
        stage_file_coverage_events(events, adapter, ledgers)?;
    ledgers.extend(ledger_delta);
    if let Some(unit_file_paths) = unit_file_paths {
        for (key, paths) in unit_file_path_delta {
            unit_file_paths.entry(key).or_default().extend(paths);
        }
    }
    Ok(())
}

/// Merge file coverage into a per-output delta.  The caller commits the
/// returned maps only after the corresponding Store transaction succeeds.
/// Keeping this delta bounded by the current worker stream avoids cloning the
/// repository-wide coverage maps while preventing failed ingestion from
/// leaking coverage into later units.
fn stage_file_coverage_events(
    events: &mut [Value],
    adapter: AdapterKind,
    ledgers: &BTreeMap<(String, String), FileCoverageLedger>,
) -> Result<FileCoverageStageDelta> {
    let Some(stage) = analysis_unit_stage(events) else {
        // Legacy whole-adapter workers are allowed to account for manifest and
        // package records that do not map one-to-one to source file rows. Keep
        // their established coverage semantics untouched.
        return Ok((BTreeMap::new(), BTreeMap::new()));
    };
    let adapter_name = adapter.name().to_owned();
    let unit_identity = analysis_unit_identity(events);
    let mut new_files = 0_u64;
    let mut seen_in_stream = BTreeSet::new();
    let mut ledger_delta = BTreeMap::new();
    let mut unit_file_path_delta = AnalysisUnitFilePaths::new();
    for event in events.iter_mut() {
        if event.get("event").and_then(Value::as_str) != Some("file_completed") {
            continue;
        }
        let (path, current) = FileCoverageLedger::from_event(event)?;
        let key = (adapter_name.clone(), path);
        let first_in_scan = !ledgers.contains_key(&key);
        let first_in_stream = seen_in_stream.insert(key.clone());
        if let Some((unit_id, _)) = &unit_identity {
            unit_file_path_delta
                .entry((adapter, unit_id.clone()))
                .or_default()
                .insert(key.1.clone());
        }
        if first_in_scan && first_in_stream {
            new_files = new_files
                .checked_add(1)
                .context("file coverage file count overflowed")?;
        }
        let merged = ledger_delta
            .get(&key)
            .or_else(|| ledgers.get(&key))
            .map(|previous| previous.merge(&current))
            .transpose()?
            .unwrap_or(current);
        merged.write_to_event(event)?;
        ledger_delta.insert(key, merged);
    }

    // Store's coverage event is additive across worker streams, while its
    // per-file table is keyed by (scan_id, adapter, path). Count a path only
    // when it first appears in this scan so syntax/semantic stages do not make
    // the aggregate file count depend on which stage arrived last.
    let (new_skipped, new_analyzed) = if stage == "semantic" {
        let skipped = seen_in_stream
            .iter()
            .filter(|key| {
                ledger_delta
                    .get(*key)
                    .or_else(|| ledgers.get(*key))
                    .is_some_and(|ledger| ledger.skipped)
            })
            .count() as u64;
        let analyzed = (seen_in_stream.len() as u64).saturating_sub(skipped);
        (skipped, analyzed)
    } else {
        // The syntax stage establishes the unique file set. The semantic stage
        // contributes the final analyzed/skipped status after it has had a
        // chance to replace the syntax projection.
        (0, 0)
    };
    for event in events.iter_mut() {
        if event.get("event").and_then(Value::as_str) != Some("scan_completed") {
            continue;
        }
        let coverage = event
            .get_mut("coverage")
            .and_then(Value::as_object_mut)
            .context("scan completion event is missing coverage")?;
        coverage.insert("files_discovered".into(), json!(new_files));
        coverage.insert("files_skipped".into(), json!(new_skipped));
        coverage.insert("files_analyzed".into(), json!(new_analyzed));
    }
    Ok((ledger_delta, unit_file_path_delta))
}

fn analysis_unit_stage(events: &[Value]) -> Option<String> {
    events.iter().find_map(|event| {
        if event.get("event").and_then(Value::as_str) != Some("profile_declared") {
            return None;
        }
        let profile = event.get("profile")?.as_object()?;
        let properties = profile.get("properties")?.as_object()?;
        is_analysis_unit_contract(
            properties
                .get("analysis_unit_contract")
                .and_then(Value::as_str),
        )
        .then(|| {
            properties
                .get("analysis_stage")?
                .as_str()
                .map(ToOwned::to_owned)
        })
        .flatten()
    })
}

fn analysis_unit_identity(events: &[Value]) -> Option<(String, String)> {
    events.iter().find_map(|event| {
        if event.get("event").and_then(Value::as_str) != Some("profile_declared") {
            return None;
        }
        let profile = event.get("profile")?.as_object()?;
        let properties = profile.get("properties")?.as_object()?;
        if !is_analysis_unit_contract(
            properties
                .get("analysis_unit_contract")
                .and_then(Value::as_str),
        ) {
            return None;
        }
        let unit_id = properties
            .get("analysis_unit_id")
            .and_then(Value::as_str)?
            .to_owned();
        let stage = properties
            .get("analysis_stage")
            .and_then(Value::as_str)?
            .to_owned();
        Some((unit_id, stage))
    })
}

fn analysis_unit_ledger_identity(events: &[Value]) -> Option<(String, String, String, String)> {
    events.iter().find_map(|event| {
        if event.get("event").and_then(Value::as_str) != Some("profile_declared") {
            return None;
        }
        let properties = event.get("profile")?.get("properties")?.as_object()?;
        if !is_analysis_unit_contract(
            properties
                .get("analysis_unit_contract")
                .and_then(Value::as_str),
        ) {
            return None;
        }
        Some((
            properties.get("analysis_unit_id")?.as_str()?.to_owned(),
            properties
                .get("analysis_unit_root")
                .and_then(Value::as_str)
                .unwrap_or(".")
                .to_owned(),
            properties.get("analysis_stage")?.as_str()?.to_owned(),
            properties
                .get("analysis_chunk_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        ))
    })
}

fn is_analysis_unit_contract(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value == ANALYSIS_UNIT_WORKER_CONTRACT_VERSION || value == "depgraph-analysis-unit-v2"
    })
}

/// The order a worker stream is ingested in. Events of one type keep their
/// stream order; events of any other type are not ingested.
const INGEST_ORDER: [&str; 9] = [
    "scan_started",
    "profile_declared",
    "node_upsert",
    "dependency_site",
    "edge_upsert",
    "diagnostic",
    "file_completed",
    "profile_completed",
    "scan_completed",
];

#[derive(Deserialize)]
struct SiteIdOnly<'a> {
    #[serde(default, borrow)]
    site: Option<IdFieldOnly<'a>>,
}

#[derive(Deserialize)]
struct EdgeSiteIdOnly<'a> {
    #[serde(default, borrow)]
    edge: Option<SiteIdFieldOnly<'a>>,
}

#[derive(Deserialize)]
struct NodeIdKindProbe<'a> {
    #[serde(default, borrow)]
    node: Option<NodeIdKindFields<'a>>,
}

#[derive(Deserialize)]
struct IdFieldOnly<'a> {
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct SiteIdFieldOnly<'a> {
    #[serde(default, borrow)]
    site_id: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct NodeIdKindFields<'a> {
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    kind: Option<Cow<'a, str>>,
}

/// Computes `Sha256::digest(canonical_json(value).as_bytes())` directly without
/// deep-cloning the JSON value tree or allocating a serialized `String`.
fn canonical_sha256_value(value: &Value) -> [u8; 32] {
    depgraph_protocol::canonical_json_sha256(value)
}

/// Refuses a `profile_declared` event that declares a profile differently than
/// another worker or an earlier event, and adds it to `delta` otherwise.
fn check_profile_upsert(
    event: &Value,
    existing: &BTreeMap<(String, String), [u8; 32]>,
    delta: &mut BTreeMap<(String, String), [u8; 32]>,
    merged_profiles: &BTreeSet<String>,
) -> Result<()> {
    if event["event"] != "profile_declared" {
        return Ok(());
    }
    let Some(profile) = event.get("profile") else {
        return Ok(());
    };
    let id = profile
        .get("id")
        .and_then(Value::as_str)
        .context("upsert object is missing id")?;
    let key = ("profile".to_owned(), id.to_owned());
    let digest = canonical_sha256_value(profile);
    if let Some(previous) = existing.get(&key).or_else(|| delta.get(&key))
        && previous != &digest
        && !merged_profiles.contains(id)
    {
        anyhow::bail!("conflicting cross-worker profile upsert for {id}");
    }
    delta.insert(key, digest);
    Ok(())
}

/// A graph event with the identity of its record, once it is finished.
pub(crate) struct GraphEvent {
    pub(crate) encoded: EncodedEvent,
    /// Its place among the graph events of the worker.
    position: usize,
    pub(crate) record: GraphRecordIdentity,
    /// Whether the record was merged with one of an earlier worker.
    merged: bool,
    failure: Option<anyhow::Error>,
}

impl GraphEvent {
    /// An event for [`finish_graph_event`].
    pub(crate) fn new(encoded: EncodedEvent) -> Self {
        Self {
            encoded,
            position: 0,
            record: GraphRecordIdentity::default(),
            merged: false,
            failure: None,
        }
    }

    pub(crate) fn kind(&self) -> Option<GraphEventKind> {
        self.encoded.kind()
    }
}

/// Notes the places of all graph events of a worker, given in its order.
pub(crate) fn in_worker_order(mut events: Vec<GraphEvent>) -> Vec<GraphEvent> {
    for (position, event) in events.iter_mut().enumerate() {
        event.position = position;
    }
    events
}

/// Finishes `events` in place, on several threads when there are many.
/// Returns the events before the first failure along with it.
pub(crate) fn finish_graph_events(
    events: impl Iterator<Item = EncodedEvent>,
    aliases: Option<&SourceBatchAliases>,
    previous_web_nodes: &HashMap<String, Value>,
) -> (Vec<GraphEvent>, Result<()>) {
    let mut events = in_worker_order(events.map(GraphEvent::new).collect());
    depgraph_protocol::parallel::update_all(&mut events, JsonTape::default, |tape, event| {
        event.failure = finish_graph_event(event, aliases, previous_web_nodes, tape).err();
    });
    let failed = events.iter().position(|event| event.failure.is_some());
    let failure = failed.and_then(|failed| {
        events.truncate(failed + 1);
        events.pop()?.failure
    });
    (events, failure.map_or(Ok(()), Err))
}

/// Applies `aliases` to a graph event, merges its node with what an earlier
/// worker stored of it, and identifies its record.
pub(crate) fn finish_graph_event(
    event: &mut GraphEvent,
    aliases: Option<&SourceBatchAliases>,
    previous_web_nodes: &HashMap<String, Value>,
    tape: &mut JsonTape,
) -> Result<()> {
    let is_node = event.encoded.name() == Some("node_upsert");
    let may_share_node = is_node && !previous_web_nodes.is_empty();
    let json = event.encoded.as_json();
    let normalized = if may_share_node {
        None
    } else {
        aliases.map_or(Some(Cow::Borrowed(json)), |aliases| {
            aliases.normalized_graph_event(json, is_node, tape)
        })
    };
    match normalized {
        Some(Cow::Borrowed(_)) => {}
        Some(Cow::Owned(json)) => event.encoded.replace_json(json),
        None => {
            let mut value = event.encoded.value()?;
            if let Some(aliases) = aliases {
                aliases.normalize(&mut value)?;
            }
            event.merged = may_share_node && merge_shared_node(&mut value, previous_web_nodes)?;
            event.encoded = EncodedEvent::from_value(&value);
        }
    }
    event.record = GraphRecordIdentity::of_event(event.encoded.as_json(), tape)?;
    Ok(())
}

/// Merges a shared node with what an earlier worker stored of it.
fn merge_shared_node(
    event: &mut Value,
    previous_web_nodes: &HashMap<String, Value>,
) -> Result<bool> {
    let node = &event["node"];
    if !node["properties"]["profile_ids"].is_array()
        || !matches!(
            node["kind"].as_str(),
            Some("file" | "symbol" | "type" | "external_system")
        )
    {
        return Ok(false);
    }
    let id = node["id"].as_str().context("semantic node has no ID")?;
    let Some(previous) = previous_web_nodes.get(id) else {
        return Ok(false);
    };
    crate::analysis_canonical::merge_shared_web_node(previous, &mut event["node"])?;
    Ok(true)
}

/// Refuses the first of `events` that upserts a record differently than
/// another worker or an earlier event, and adds the others to `delta`. The
/// events have one name and come by ID and then by position.
fn check_graph_upserts(
    events: &[GraphEvent],
    existing: &BTreeMap<(String, String), [u8; 32]>,
    delta: &mut BTreeMap<(String, String), [u8; 32]>,
) -> Result<()> {
    let kind = events
        .first()
        .and_then(GraphEvent::kind)
        .context("event is not a graph event")?
        .record_key();
    let mut upserts = Vec::with_capacity(events.len());
    let mut refused = None::<&GraphEvent>;
    for same_id in events.chunk_by(|left, right| left.record.id == right.record.id) {
        let conflict = match &same_id[0].record.id {
            // An event without an ID is refused below.
            None => Some(&same_id[0]),
            Some(id) => {
                let key = (kind.to_owned(), id.clone());
                let conflict = conflicting_upsert(same_id, existing.get(&key));
                upserts.push((key, same_id[same_id.len() - 1].record.digest));
                conflict
            }
        };
        refused = refused
            .into_iter()
            .chain(conflict)
            .min_by_key(|event| event.position);
    }
    if let Some(event) = refused {
        let id = event
            .record
            .id
            .as_deref()
            .context("upsert object is missing id")?;
        anyhow::bail!("conflicting cross-worker {kind} upsert for {id}");
    }
    delta.append(&mut upserts.into_iter().collect());
    Ok(())
}

/// The first of the upserts of one record that differs from what another
/// worker `stored`, or else from the first upsert. A record that was merged may
/// differ, and so may its later upserts.
fn conflicting_upsert<'a>(
    upserts: &'a [GraphEvent],
    stored: Option<&[u8; 32]>,
) -> Option<&'a GraphEvent> {
    let expected = stored.unwrap_or(&upserts[0].record.digest);
    upserts
        .iter()
        .take_while(|upsert| !upsert.merged)
        .find(|upsert| &upsert.record.digest != expected)
}

/// Ingests what an analysis unit returned after the results in `ingested`.
fn ingest_unit_output(
    store: &mut Store,
    scan_id: &str,
    mut output: WorkerOutput<impl Copy + Into<RepositoryAdapter>>,
    ingested: &mut IngestedResults,
    ahead: Option<EventsAhead>,
) -> Result<()> {
    let adapter = output.adapter.into();
    let stderr = std::mem::take(&mut output.stderr);
    let stderr_truncated = output.stderr_truncated;
    store.save_adapter_log(scan_id, adapter.name(), &stderr, stderr_truncated)?;
    let result = store_worker_output(
        store,
        scan_id,
        output,
        ahead,
        Some(&mut ingested.global_upserts),
        Some(&mut ingested.file_coverage_ledgers),
        Some(&mut ingested.unit_file_paths),
        Some(&mut ingested.pending_unit_completions),
    );
    if result.is_err() && store.has_rows_ahead() {
        // The log of a refused result stays, unlike what else came after the rows.
        store.discard_rows_ahead()?;
        store.save_adapter_log(scan_id, adapter.name(), &stderr, stderr_truncated)?;
    }
    result
}

#[cfg(test)]
fn ingest_worker_output(
    store: &mut Store,
    scan_id: &str,
    output: WorkerOutput<impl Into<RepositoryAdapter>>,
    global_upserts: Option<&mut BTreeMap<(String, String), [u8; 32]>>,
    file_coverage_ledgers: Option<&mut BTreeMap<(String, String), FileCoverageLedger>>,
    unit_file_paths: Option<&mut AnalysisUnitFilePaths>,
    pending_analysis_unit_completions: Option<&mut PendingAnalysisUnitCompletions>,
) -> Result<()> {
    store_worker_output(
        store,
        scan_id,
        output,
        None,
        global_upserts,
        file_coverage_ledgers,
        unit_file_paths,
        pending_analysis_unit_completions,
    )
}

/// Stores a result. The Store holds the rows of its graph events already if
/// they are `ahead`.
#[allow(clippy::too_many_arguments)]
fn store_worker_output(
    store: &mut Store,
    scan_id: &str,
    output: WorkerOutput<impl Into<RepositoryAdapter>>,
    ahead: Option<EventsAhead>,
    global_upserts: Option<&mut BTreeMap<(String, String), [u8; 32]>>,
    file_coverage_ledgers: Option<&mut BTreeMap<(String, String), FileCoverageLedger>>,
    unit_file_paths: Option<&mut AnalysisUnitFilePaths>,
    pending_analysis_unit_completions: Option<&mut PendingAnalysisUnitCompletions>,
) -> Result<()> {
    let adapter = output.adapter.into();
    let worker_error = output.error.clone();
    // Node, site, edge, and diagnostic events stay JSON text; a large stream
    // held as JSON values dominated the core's memory (#598). They are finished
    // and identified here, and the Store reads their rows from the text. The few
    // events before and after them are parsed once.
    let mut buckets: [Vec<EncodedEvent>; INGEST_ORDER.len()] = Default::default();
    for event in output.events.into_encoded() {
        if let Some(rank) = event
            .name()
            .and_then(|name| INGEST_ORDER.iter().position(|ordered| *ordered == name))
        {
            buckets[rank].push(event);
        }
    }
    let [
        scan_started_bucket,
        profile_declared_bucket,
        nodes_bucket,
        sites_bucket,
        mut edges_bucket,
        diagnostics_bucket,
        file_completed_bucket,
        profile_completed_bucket,
        scan_completed_bucket,
    ] = buckets;
    let mut head = Vec::with_capacity(scan_started_bucket.len() + profile_declared_bucket.len());
    for bucket in [scan_started_bucket, profile_declared_bucket] {
        for event in &bucket {
            head.push(event.value()?);
        }
    }
    let ledger_identity = analysis_unit_ledger_identity(&head);
    let mut tail = Vec::with_capacity(
        file_completed_bucket.len() + profile_completed_bucket.len() + scan_completed_bucket.len(),
    );
    for bucket in [
        file_completed_bucket,
        profile_completed_bucket,
        scan_completed_bucket,
    ] {
        for event in &bucket {
            tail.push(event.value()?);
        }
    }
    if worker_error.is_some() && !edges_bucket.is_empty() {
        let mut available_sites = std::collections::HashSet::with_capacity(sites_bucket.len());
        for event in &sites_bucket {
            let parsed: SiteIdOnly<'_> = serde_json::from_str(event.as_json())
                .context("retained worker event is not valid JSON")?;
            if let Some(site_id) = parsed.site.and_then(|site| site.id) {
                available_sites.insert(site_id.into_owned());
            }
        }
        // A truncated but otherwise valid protocol prefix can contain an edge
        // before its dependency_site. Do not let that edge's store FK roll
        // back independent nodes, diagnostics, and coverage from the prefix.
        let mut retained = Vec::with_capacity(edges_bucket.len());
        for event in edges_bucket {
            let parsed: EdgeSiteIdOnly<'_> = serde_json::from_str(event.as_json())
                .context("retained worker event is not valid JSON")?;
            let keep = parsed
                .edge
                .and_then(|edge| edge.site_id)
                .is_none_or(|site_id| available_sites.contains(site_id.as_ref()));
            if keep {
                retained.push(event);
            }
        }
        edges_bucket = retained;
    }
    let mut file_coverage_delta: BTreeMap<(String, String), FileCoverageLedger> = BTreeMap::new();
    let mut unit_file_path_delta = AnalysisUnitFilePaths::new();
    if let RepositoryAdapter::Scheduled(adapter) = adapter
        && let Some(existing) = file_coverage_ledgers.as_deref()
    {
        // File coverage reads the profile declarations and rewrites only file
        // and scan completions, none of which is a graph event.
        let head_len = head.len();
        let mut control = head;
        control.append(&mut tail);
        (file_coverage_delta, unit_file_path_delta) =
            stage_file_coverage_events(&mut control, adapter, existing)?;
        tail = control.split_off(head_len);
        head = control;
    }
    let aliases = SourceBatchAliases::collect(&head)?;
    if let Some(aliases) = aliases.as_ref() {
        for event in &mut head {
            aliases.normalize(event)?;
        }
        for event in &mut tail {
            aliases.normalize(event)?;
        }
    }
    let merge_web_memberships = adapter == AdapterKind::Web
        && head.iter().any(|event| {
            event["event"] == "profile_declared"
                && event["profile"]["properties"]["analysis_unit_contract"]
                    == "depgraph-analysis-unit-v2"
        });
    let mut merged_profiles = BTreeSet::new();
    for event in &mut head {
        if event["event"] != "profile_declared"
            || event["profile"]["properties"]["analysis_unit_contract"]
                != "depgraph-analysis-unit-v2"
        {
            continue;
        }
        let id = event["profile"]["id"]
            .as_str()
            .context("source-batch profile is missing its logical ID")?
            .to_owned();
        if let Some(previous) = store.load_scan_profile_declaration(scan_id, &id)? {
            crate::analysis_canonical::merge_logical_profile(&previous, &mut event["profile"])?;
            merged_profiles.insert(id);
        }
    }
    let mut previous_web_nodes = HashMap::<String, Value>::new();
    if merge_web_memberships && !nodes_bucket.is_empty() {
        let should_probe = match global_upserts.as_deref() {
            None => true,
            Some(existing) => existing
                .range(("node".to_owned(), String::new())..)
                .next()
                .is_some_and(|((kind, _), _)| kind == "node"),
        };
        if should_probe {
            let mut key_buf = ("node".to_owned(), String::new());
            for event in &nodes_bucket {
                let probe: NodeIdKindProbe<'_> = serde_json::from_str(event.as_json())
                    .context("retained worker event is not valid JSON")?;
                let Some(node) = probe.node else {
                    continue;
                };
                if !matches!(
                    node.kind.as_deref(),
                    Some("file" | "symbol" | "type" | "external_system")
                ) {
                    continue;
                }
                let Some(id) = node.id else {
                    continue;
                };
                if previous_web_nodes.contains_key(id.as_ref()) {
                    continue;
                }
                let may_exist = match global_upserts.as_deref() {
                    None => true,
                    Some(existing) => {
                        key_buf.1.clear();
                        key_buf.1.push_str(id.as_ref());
                        existing.contains_key(&key_buf)
                    }
                };
                if may_exist
                    && let Some(previous) = store.load_scan_node_payload(scan_id, id.as_ref())?
                {
                    previous_web_nodes.insert(id.into_owned(), previous);
                }
            }
        }
    }
    let mut pending_delta = PendingAnalysisUnitCompletions::new();
    if let RepositoryAdapter::Scheduled(adapter) = adapter
        && pending_analysis_unit_completions.is_some()
        && let Some((unit_id, stage)) = analysis_unit_identity(&head)
    {
        let key = (adapter, unit_id, stage);
        let mut retained = Vec::with_capacity(tail.len());
        for event in tail {
            if matches!(
                event.get("event").and_then(Value::as_str),
                Some("profile_completed") | Some("scan_completed")
            ) {
                pending_delta.entry(key.clone()).or_default().push(event);
            } else {
                retained.push(event);
            }
        }
        tail = retained;
    }
    let mut global_upsert_delta = BTreeMap::new();
    if let Some(existing) = global_upserts.as_deref() {
        for event in &head {
            check_profile_upsert(event, existing, &mut global_upsert_delta, &merged_profiles)?;
        }
    }
    let graph_events = [nodes_bucket, sites_bucket, edges_bucket, diagnostics_bucket]
        .into_iter()
        .flatten();
    let is_ahead = ahead.is_some();
    let (mut graph_events, finished) = match ahead {
        Some(ahead) => {
            // Building the indexes takes memory, and the Store has the rows.
            drop(graph_events);
            let mut events = ahead.into_events();
            events.sort_by_cached_key(GraphEvent::kind);
            (events, Ok(()))
        }
        None => finish_graph_events(graph_events, aliases.as_ref(), &previous_web_nodes),
    };
    for events in
        graph_events.chunk_by_mut(|left, right| left.encoded.name() == right.encoded.name())
    {
        // The store keeps nodes, sites and edges in ID order, so writing them in
        // that order touches each of its pages once. Events with one ID keep
        // their order, because the last one wins.
        events.sort_by(|left, right| left.record.id.cmp(&right.record.id));
        if let Some(existing) = global_upserts.as_deref() {
            check_graph_upserts(events, existing, &mut global_upsert_delta)?;
        }
        if events[0].encoded.name() == Some("diagnostic") {
            // The position of a diagnostic becomes its ordinal.
            events.sort_unstable_by_key(|event| event.position);
        }
    }
    finished?;
    let ledger = match &ledger_identity {
        Some((unit_id, unit_root, stage, chunk_id))
            if store
                .analysis_unit_ledger_contains(scan_id, unit_id, unit_root, stage, chunk_id)? =>
        {
            Some(AnalysisUnitResult {
                unit_id,
                unit_root,
                stage,
                chunk_id,
                status: if worker_error.is_some() {
                    "failed"
                } else {
                    "completed"
                },
                reused: false,
                error: worker_error.as_deref(),
            })
        }
        // Keep the legacy ingestion contract for callers that pass a
        // worker-prefixed stream without initializing a unit ledger.
        // Scheduled attempts always initialize the row above, so this
        // fallback cannot make an unplanned unit complete an attempt.
        _ => None,
    };
    if is_ahead {
        drop(graph_events);
        store.finish_rows_ahead(&head, &tail, ledger.as_ref())?;
    } else {
        let mut graph_events = graph_events
            .into_iter()
            .map(|event| event.encoded.into_json())
            .collect::<Vec<_>>();
        // The list still has the room of the larger events.
        graph_events.shrink_to_fit();
        store.ingest_graph_events(scan_id, &head, graph_events, &tail, ledger.as_ref())?;
    }

    // The Store transaction is the commit point for the in-memory indexes as
    // well.  A failed event batch must not leave a global upsert, file
    // coverage entry, or deferred completion visible to a later unit.
    if let Some(global_upserts) = global_upserts {
        if global_upserts.is_empty() {
            *global_upserts = global_upsert_delta;
        } else {
            global_upserts.extend(global_upsert_delta);
        }
    }
    if let Some(file_coverage_ledgers) = file_coverage_ledgers {
        file_coverage_ledgers.extend(file_coverage_delta);
    }
    if let Some(unit_file_paths) = unit_file_paths {
        for (key, paths) in unit_file_path_delta {
            unit_file_paths.entry(key).or_default().extend(paths);
        }
    }
    if let Some(pending_analysis_unit_completions) = pending_analysis_unit_completions {
        for (key, events) in pending_delta {
            pending_analysis_unit_completions
                .entry(key)
                .or_default()
                .extend(events);
        }
    }
    if let Some(error) = worker_error {
        anyhow::bail!("{} worker failed: {error}", adapter.name());
    }
    Ok(())
}

fn finalize_analysis_unit_completions(
    store: &mut Store,
    pending: &mut PendingAnalysisUnitCompletions,
    unit_file_paths: &AnalysisUnitFilePaths,
    ledgers: &BTreeMap<(String, String), FileCoverageLedger>,
    allow_semantic_join: bool,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }

    for events in pending.values_mut() {
        crate::analysis_canonical::coalesce_stage_completions(events)?;
    }

    let stage_keys = pending.keys().cloned().collect::<Vec<_>>();
    let mut semantic_joins = BTreeSet::new();
    for (adapter, unit_id, stage) in &stage_keys {
        if stage != "syntax" || !allow_semantic_join {
            continue;
        }
        let semantic_key = (*adapter, unit_id.clone(), "semantic".to_owned());
        let Some(semantic_events) = pending.get(&semantic_key) else {
            continue;
        };
        let Some(syntax_events) = pending.get(&(*adapter, unit_id.clone(), stage.clone())) else {
            continue;
        };
        let typed_key = (*adapter, unit_id.clone(), "typed".to_owned());
        let typed_complete = match pending.get(&typed_key) {
            Some(events) => {
                *adapter == AdapterKind::Go
                    && has_completion_pair(events)
                    && reports_completeness(events, "syntax-complete")
                    && typed_profiles_complete(store, events)?
            }
            None => true,
        };
        if has_completion_pair(syntax_events)
            && has_completion_pair(semantic_events)
            && reports_completeness(syntax_events, "syntax-complete")
            && reports_completeness(semantic_events, "semantic-complete")
            && typed_complete
        {
            semantic_joins.insert((*adapter, unit_id.clone()));
        }
    }

    for (adapter, unit_id, stage) in &stage_keys {
        let owner = if pending.contains_key(&(*adapter, unit_id.clone(), "syntax".to_owned())) {
            "syntax"
        } else {
            "semantic"
        };
        let is_owner = stage == owner;
        let Some(events) = pending.get_mut(&(*adapter, unit_id.clone(), stage.clone())) else {
            continue;
        };
        let counts = unit_file_counts(*adapter, unit_id, unit_file_paths, ledgers);
        let joined = semantic_joins.contains(&(*adapter, unit_id.clone()));
        for event in events {
            match event.get("event").and_then(Value::as_str) {
                Some("profile_completed") => {
                    set_coverage_file_counts(event, counts)?;
                    // A profile completion describes one stage's facts. Keep
                    // syntax profiles syntax-only even when their scan-level
                    // projection participates in a successful stage join.
                    set_semantic_completeness(event, stage == "semantic" && joined)?;
                }
                Some("scan_completed") => {
                    set_coverage_file_counts(event, if is_owner { counts } else { (0, 0, 0) })?;
                    set_semantic_completeness(event, joined)?;
                    if stage == "syntax" && joined {
                        remove_coverage_reason(event, "go-packages-parser-fallback")?;
                    }
                }
                _ => {}
            }
        }
    }

    // Profile completion rows are independent upserts, while scan completion
    // rows are merged by the Store. Ingest profiles first so the final scan
    // completeness is the intersection of the joined stage projections.
    let mut ordered = Vec::new();
    for events in pending.values() {
        ordered.extend(events.iter().filter(|event| {
            event.get("event").and_then(Value::as_str) == Some("profile_completed")
        }));
    }
    for events in pending.values() {
        ordered.extend(
            events.iter().filter(|event| {
                event.get("event").and_then(Value::as_str) == Some("scan_completed")
            }),
        );
    }
    let refs = ordered.into_iter().collect::<Vec<_>>();
    store.ingest_events(&refs)?;
    pending.clear();
    Ok(())
}

fn has_completion_pair(events: &[Value]) -> bool {
    let profile_completed = events
        .iter()
        .any(|event| event.get("event").and_then(Value::as_str) == Some("profile_completed"));
    let scan_completed = events
        .iter()
        .any(|event| event.get("event").and_then(Value::as_str) == Some("scan_completed"));
    profile_completed && scan_completed
}

fn typed_profiles_complete(store: &Store, events: &[Value]) -> Result<bool> {
    for event in events
        .iter()
        .filter(|event| event["event"] == "profile_completed")
    {
        let scan_id = event["scan_id"]
            .as_str()
            .context("typed completion has no scan ID")?;
        let profile_id = event["profile_id"]
            .as_str()
            .context("typed completion has no profile ID")?;
        let Some(profile) = store.load_scan_profile_declaration(scan_id, profile_id)? else {
            return Ok(false);
        };
        if profile["language"] != "go"
            || profile["properties"]["analysis_stage"] != "typed"
            || profile["properties"]["go_typed_stage_complete"] != "true"
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn reports_completeness(events: &[Value], level: &str) -> bool {
    !events.is_empty()
        && events.iter().all(|event| {
            event
                .get("coverage")
                .and_then(|coverage| coverage.get("completeness"))
                .and_then(Value::as_array)
                .is_some_and(|levels| levels.iter().any(|value| value.as_str() == Some(level)))
        })
}

fn unit_file_counts(
    adapter: AdapterKind,
    unit_id: &str,
    unit_file_paths: &AnalysisUnitFilePaths,
    ledgers: &BTreeMap<(String, String), FileCoverageLedger>,
) -> (u64, u64, u64) {
    let paths = unit_file_paths
        .get(&(adapter, unit_id.to_owned()))
        .into_iter()
        .flat_map(|paths| paths.iter());
    let mut discovered = 0_u64;
    let mut skipped = 0_u64;
    for path in paths {
        discovered = discovered.saturating_add(1);
        if ledgers
            .get(&(adapter.name().to_owned(), path.clone()))
            .is_some_and(|ledger| ledger.skipped)
        {
            skipped = skipped.saturating_add(1);
        }
    }
    let analyzed = discovered.saturating_sub(skipped);
    (discovered, analyzed, skipped)
}

fn set_coverage_file_counts(event: &mut Value, counts: (u64, u64, u64)) -> Result<()> {
    let coverage = event
        .get_mut("coverage")
        .and_then(Value::as_object_mut)
        .context("analysis-unit completion event is missing coverage")?;
    coverage.insert("files_discovered".into(), json!(counts.0));
    coverage.insert("files_analyzed".into(), json!(counts.1));
    coverage.insert("files_skipped".into(), json!(counts.2));
    Ok(())
}

fn set_semantic_completeness(event: &mut Value, include: bool) -> Result<()> {
    let coverage = event
        .get_mut("coverage")
        .and_then(Value::as_object_mut)
        .context("analysis-unit completion event is missing coverage")?;
    let completeness = coverage
        .entry("completeness")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .context("analysis-unit completion completeness is not an array")?;
    completeness.retain(|level| level.as_str() != Some("semantic-complete"));
    if include {
        completeness.push(Value::String("semantic-complete".to_owned()));
    }
    completeness.sort_by_key(Value::to_string);
    completeness.dedup();
    Ok(())
}

fn remove_coverage_reason(event: &mut Value, reason: &str) -> Result<()> {
    let coverage = event
        .get_mut("coverage")
        .and_then(Value::as_object_mut)
        .context("analysis-unit completion event is missing coverage")?;
    let Some(reasons) = coverage.get_mut("reasons").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    reasons.retain(|value| value.as_str() != Some(reason));
    Ok(())
}

fn add_core_diagnostic(
    store: &mut Store,
    scan_id: &str,
    severity: &str,
    code: &str,
    message: &str,
    identity: &str,
) -> Result<()> {
    add_core_diagnostic_inner(store, scan_id, severity, code, message, identity, None)
}

fn add_core_diagnostic_at_path(
    store: &mut Store,
    scan_id: &str,
    severity: &str,
    code: &str,
    message: &str,
    identity: &str,
    path: &str,
) -> Result<()> {
    add_core_diagnostic_inner(
        store,
        scan_id,
        severity,
        code,
        message,
        identity,
        Some(path),
    )
}

#[allow(clippy::too_many_arguments)]
fn add_core_diagnostic_inner(
    store: &mut Store,
    scan_id: &str,
    severity: &str,
    code: &str,
    message: &str,
    identity: &str,
    path: Option<&str>,
) -> Result<()> {
    let mut hasher = Sha256::new();
    hasher.update(b"depgraph-core-diagnostic-v1\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(identity.as_bytes());
    let id = format!("diagnostic:{}", hex::encode(hasher.finalize()));
    let mut diagnostic = json!({
        "id":id,
        "severity":severity,
        "code":code,
        "message":message
    });
    if let Some(path) = path {
        diagnostic["path"] = Value::String(path.to_owned());
    }
    store.ingest_event(&json!({
        "event":"diagnostic",
        "protocol_version":"1.0",
        "scan_id":scan_id,
        "adapter":"core",
        "adapter_version":env!("CARGO_PKG_VERSION"),
        "seq":0,
        "diagnostic":diagnostic
    }))
}

fn ingest_empty_coverage(store: &mut Store, scan_id: &str) -> Result<()> {
    store.ingest_event(&json!({
        "event":"scan_completed",
        "protocol_version":"1.0",
        "scan_id":scan_id,
        "adapter":"core",
        "adapter_version":env!("CARGO_PKG_VERSION"),
        "seq":1,
        "coverage":{
            "profiles":0,
            "files_discovered":0,
            "files_analyzed":0,
            "files_skipped":0,
            "dependency_sites":0,
            "resolved":0,
            "candidates":0,
            "external":0,
            "unresolved":0,
            "unsupported_syntax":0,
            "project_code_executed":false,
            "completeness":["syntax-complete"],
            "reasons":[]
        }
    }))
}

fn snapshot_outcome(store: &Store, scan_id: &str, exit_code: u8) -> Result<ScanOutcome> {
    // This helper is used only after cancellation or a non-promoted terminal
    // result. Its summary only needs retained metadata; explicit partial
    // queries can load the graph separately without making summary reporting
    // reconstruct every node, site, edge, evidence, and profile correlation.
    let metadata = store.load_terminal_scan_metadata(scan_id)?;
    Ok(ScanOutcome {
        scan_id: scan_id.to_owned(),
        status: metadata.status,
        exit_code,
        error: metadata.error,
        coverage: metadata.coverage,
        diagnostics: metadata.diagnostics,
        cache_events: metadata.cache_events,
        policy: None,
        performance: None,
        analysis: None,
        analysis_coverage: None,
    })
}

/// The per-unit failure maps are shared between the ingestion closure and the
/// re-split pass of one scan future; the lock is never held across an await.
fn lock_failures<T>(failures: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    failures
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Typed units retained across a re-split still own the reference fingerprints
/// a replacement semantic executor must bind. Failed or superseded units are
/// not included; a missing fingerprint is recorded as `None` so the executor
/// refuses the semantic checkpoint rather than hashing an empty set.
fn retained_typed_reference_fingerprints(
    analysis: &AnalysisExecutionProgress,
    execution_unit_ids: &[Option<String>],
    plan: &AnalysisSplitPlan,
    retained_ids: &[String],
) -> Vec<TypedReferenceFingerprint> {
    let retained = retained_ids.iter().cloned().collect::<BTreeSet<_>>();
    analysis
        .units
        .iter()
        .enumerate()
        .filter_map(|(index, unit)| {
            if unit.stage != "typed" || unit.status != "completed" {
                return None;
            }
            let id = execution_unit_ids.get(index)?.as_ref()?;
            if !retained.contains(id) {
                return None;
            }
            let execution = plan.execution_unit(id)?;
            if execution.loader.kind != AnalysisLoaderKind::Package {
                return None;
            }
            Some(TypedReferenceFingerprint {
                unit_id: execution.unit_id.clone(),
                package_roots: execution.loader.package_roots.iter().cloned().collect(),
                fingerprint: unit
                    .loader
                    .get("go_reference_fingerprint")
                    .cloned()
                    .filter(|value| !value.is_empty()),
            })
        })
        .collect()
}

/// Add each unit's static unknown references to its diagnosis; worker facts
/// are never filled in for a unit that did not produce a stream.
fn attach_plan_unknown_references(
    analysis: &mut AnalysisExecutionProgress,
    ledger_records: &[AnalysisUnitLedgerRecord],
    superseded: &BTreeSet<usize>,
    plan: Option<&AnalysisPlan>,
) {
    let Some(plan) = plan else {
        return;
    };
    // The references belong to the logical unit, so only the first current
    // chunk of its last stage reports them.  Re-split replacements are
    // appended to the ledger, so the stage is ranked rather than ordered.
    let mut reporter = BTreeMap::<&str, (Option<AnalysisStage>, usize)>::new();
    for (index, record) in ledger_records.iter().enumerate() {
        let stage =
            serde_json::from_value::<AnalysisStage>(Value::from(record.stage.as_str())).ok();
        if !superseded.contains(&index)
            && reporter
                .get(record.unit_id.as_str())
                .is_none_or(|(current, _)| stage > *current)
        {
            reporter.insert(&record.unit_id, (stage, index));
        }
    }
    for (unit_id, (_, index)) in reporter {
        if let Some(unit) = plan.unit(unit_id) {
            analysis.units[index]
                .diagnosis
                .get_or_insert_with(Default::default)
                .set_plan_unknown_references(unit);
        }
    }
}

fn analysis_ledger_records(
    scan_id: &str,
    work: &[AnalysisWorkItem],
    plan: Option<&AnalysisPlan>,
    include_python: bool,
) -> Vec<AnalysisUnitLedgerRecord> {
    work.iter()
        .map(|item| {
            (
                item.unit_id.as_str(),
                item.spec.adapter.name(),
                item.request.as_ref(),
            )
        })
        .chain(include_python.then_some(("python:repository", "python", None)))
        .map(|(unit_id, adapter, request)| {
            let logical_unit_id = request
                .and_then(|request| request["unit_id"].as_str())
                .unwrap_or(unit_id);
            let unit = plan.and_then(|plan| plan.unit(logical_unit_id));
            let source_paths = request_paths(request, "source_paths");
            let mut context_paths = request_paths(request, "context_paths");
            if context_paths.is_empty() {
                context_paths = source_paths.clone();
            }
            let auxiliary_paths = request_paths(request, "auxiliary_paths");
            let contract_version = request
                .and_then(|request| request["contract_version"].as_str())
                .unwrap_or("depgraph-analysis-unit-legacy")
                .to_owned();
            let stage = request
                .and_then(|request| request["stage"].as_str())
                .unwrap_or("repository")
                .to_owned();
            let unit_root = request
                .and_then(|request| request["unit_root"].as_str())
                .or_else(|| unit.map(|unit| unit.unit_root.as_str()))
                .unwrap_or(".")
                .to_owned();
            let chunk_id = request
                .and_then(|request| request["chunk_id"].as_str())
                .unwrap_or("")
                .to_owned();
            let chunk_index = request.and_then(|request| request["chunk_index"].as_u64());
            let chunk_count = request.and_then(|request| request["chunk_count"].as_u64());
            let context_fingerprint = request
                .and_then(|request| request["context_fingerprint"].as_str())
                .map(ToOwned::to_owned);
            let input_fingerprint = request
                .and_then(|request| request["input_fingerprint"].as_str())
                .map(ToOwned::to_owned)
                .or_else(|| unit.map(|unit| unit.input_fingerprint.clone()));
            let dependency_ids = unit
                .map(|unit| unit.dependency_ids.clone())
                .unwrap_or_default();
            let unknown_dependencies = request
                .and_then(|request| request["unknown_dependencies"].as_bool())
                .unwrap_or_else(|| unit.is_some_and(|unit| unit.unknown_dependencies));
            AnalysisUnitLedgerRecord {
                scan_id: scan_id.to_owned(),
                contract_version,
                unit_id: logical_unit_id.to_owned(),
                adapter: adapter.to_owned(),
                unit_root,
                stage,
                chunk_id,
                chunk_index,
                chunk_count,
                status: "queued".to_owned(),
                reused: false,
                source_paths,
                context_paths,
                auxiliary_paths,
                context_fingerprint,
                input_fingerprint,
                dependency_ids,
                unknown_dependencies,
                error: None,
            }
        })
        .collect()
}

fn request_paths(request: Option<&Value>, key: &str) -> Vec<String> {
    let mut paths = request
        .and_then(|request| request[key].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    paths
}

fn analysis_contract_version(records: &[AnalysisUnitLedgerRecord]) -> &str {
    let mut contracts = records
        .iter()
        .map(|record| record.contract_version.as_str())
        .collect::<BTreeSet<_>>();
    if contracts.len() == 1 {
        contracts
            .pop_first()
            .unwrap_or("depgraph-analysis-unit-legacy")
    } else if contracts.is_empty() {
        "depgraph-analysis-unit-legacy"
    } else {
        "depgraph-analysis-unit-mixed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::prepare_scan_cache;
    use crate::{results_ahead::FinishedEvents, worker::ArrivingEvents};
    use depgraph_store::{CACHE_CONTRACT_VERSION, CacheKey};

    #[test]
    fn staged_and_chunked_units_report_their_plan_unknown_references_once() -> Result<()> {
        let temp = tempfile::tempdir()?;
        std::fs::write(
            temp.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0","private":true}"#,
        )?;
        std::fs::create_dir(temp.path().join("src"))?;
        std::fs::write(
            temp.path().join("src/index.ts"),
            "import { helper } from \"cloudflare:worker\";\n",
        )?;
        let plan = crate::analysis_plan::discover_analysis_plan(
            temp.path(),
            &Config::default(),
            &crate::analysis_plan::AnalysisPlanInput::new(["profile:test"], "chunk-diagnosis"),
        )?;
        let unit = plan
            .units
            .iter()
            .find(|unit| unit.unknown_dependencies)
            .expect("the typo import must be an unknown reference");
        let mut records = Vec::new();
        let mut analysis = AnalysisExecutionProgress::default();
        // A re-split replaces the first syntax record at the end of the ledger.
        let stages = [
            ("syntax", 0),
            ("semantic", 0),
            ("semantic", 1),
            ("syntax", 0),
        ];
        for (stage, chunk_index) in stages {
            records.push(serde_json::from_value::<AnalysisUnitLedgerRecord>(json!({
                "scan_id":"scan","contract_version":"v2","unit_id":unit.id,"adapter":"web",
                "unit_root":".","stage":stage,"chunk_id":format!("chunk-{chunk_index}"),
                "chunk_index":chunk_index,"chunk_count":2,"status":"completed","reused":false,
                "source_paths":[],"context_paths":[],"auxiliary_paths":[],
                "context_fingerprint":null,"input_fingerprint":null,"dependency_ids":[],
                "unknown_dependencies":true,"error":null}))?);
            analysis.units.push(serde_json::from_value(json!({
                "unit_id":format!("chunk-{chunk_index}"),"adapter":"web",
                "status":"completed","reused":false}))?);
        }
        attach_plan_unknown_references(&mut analysis, &records, &BTreeSet::from([0]), Some(&plan));
        let counts = analysis
            .units
            .iter()
            .map(|unit| {
                unit.diagnosis
                    .as_ref()
                    .map(|diagnosis| diagnosis.unknown_dependencies)
            })
            .collect::<Vec<_>>();
        assert_eq!(counts, [None, Some(1), None, None]);
        Ok(())
    }

    #[test]
    fn scan_profiles_restrict_configured_web_environments() -> Result<()> {
        let config = Config::parse("[profiles]\nweb_environments = ['browser', 'edge']")?;
        let select = |names: &[&str]| {
            let options = ScanOptions {
                exclude: vec![],
                profiles: names.iter().map(|name| name.to_string()).collect(),
            };
            options.with_plan(config.clone(), |effective| {
                Ok(effective.profiles.web_environments.clone())
            })
        };
        assert_eq!(select(&["edge"])?, ["edge"]);
        assert_eq!(
            select(&["browser", "edge", "browser"])?,
            ["browser", "edge"]
        );
        assert_eq!(select(&["web", "edge"])?, ["browser", "edge"]);
        assert!(select(&["edge", "server"]).is_err());
        Ok(())
    }

    #[test]
    fn analysis_unit_failure_metadata_is_bounded_and_excludes_worker_stderr() {
        assert_eq!(
            analysis_unit_error_detail("worker failed\nexit code 1\t; stderr: raw\nworker output"),
            "worker failed exit code 1 "
        );
        let bounded = analysis_unit_error_detail(&"\u{754c}".repeat(16 * 1024));
        assert!(bounded.len() <= 16 * 1024);
        assert_eq!(bounded.len(), 16 * 1024 - 1);
        assert!(bounded.chars().all(|character| !character.is_control()));
    }

    #[test]
    fn worker_timeout_diagnostic_reports_only_the_last_safe_progress_phase() {
        let failure = ScanFailure::with_kind(
            AdapterKind::Web,
            concat!(
                "web worker failed: timed out; stderr: ",
                "depgraph-progress phase=typescript_definition_graph status=completed duration_ms=10\n",
                "depgraph-progress phase=typescript_dependency_graph status=started source_files=188\n",
                "untrusted trailing detail phase=/private/repository",
            )
            .to_owned(),
            WorkerFailureKind::Timeout,
        );

        assert_eq!(
            failure.diagnostic_message(),
            "worker-failure:web:timeout; last_progress_phase=typescript_dependency_graph"
        );
    }

    #[test]
    fn worker_launch_diagnostic_reports_launch_phase_without_progress() {
        let failure = ScanFailure::with_kind(
            AdapterKind::Web,
            "failed to start node: No such file or directory".to_owned(),
            WorkerFailureKind::Launch,
        );
        assert_eq!(
            failure.diagnostic_message(),
            "worker-failure:web:launch; failure_phase=launch"
        );
        assert_eq!(failure.stable_identity(), "worker-failure:web:launch");
    }

    #[test]
    fn worker_other_diagnostic_infers_inventory_or_typescript_phase() {
        let inventory = ScanFailure::with_kind(
            AdapterKind::Web,
            "web worker failed: inventory walk failed".to_owned(),
            WorkerFailureKind::Other,
        );
        assert_eq!(
            inventory.diagnostic_message(),
            "worker-failure:web:other; failure_phase=inventory"
        );
        let typescript = ScanFailure::with_kind(
            AdapterKind::Web,
            "web worker failed: typescript program create failed".to_owned(),
            WorkerFailureKind::Other,
        );
        assert_eq!(
            typescript.diagnostic_message(),
            "worker-failure:web:other; failure_phase=typescript"
        );
    }

    #[test]
    fn worker_phase_profile_accepts_only_completed_bounded_metrics() {
        let output = WorkerOutput {
            adapter: AdapterKind::Rust,
            events: WorkerEvents::default(),
            stderr: concat!(
                "depgraph-progress phase=rust_hir_vfs status=completed duration_ms=7 items=31 bytes=2048\n",
                "depgraph-progress phase=rust_hir_semantic status=started items=7600\n",
                "untrusted phase=repository_secret duration_ms=999\n",
            )
            .into(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };

        assert_eq!(
            worker_phase_performance(&output)
                .into_iter()
                .map(|phase| (phase.phase, phase.duration_ms, phase.items, phase.bytes))
                .collect::<Vec<_>>(),
            vec![("rust_hir_vfs".into(), 7, 31, 2048)]
        );
    }

    fn test_worker_spec(adapter: AdapterKind, program: PathBuf) -> WorkerSpec {
        WorkerSpec {
            adapter,
            program: program.clone().into_os_string(),
            leading_args: Vec::new(),
            display: program.display().to_string(),
            artifact_path: program,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        }
    }

    fn ingest_policy_fixture(store: &mut Store, scan_id: &str) -> Result<()> {
        let common = |event: &str, seq: u64| {
            json!({
                "event":event,
                "protocol_version":"1.0",
                "scan_id":scan_id,
                "adapter":"web",
                "adapter_version":"0.1.0",
                "seq":seq
            })
        };
        let mut profile = common("profile_declared", 1);
        profile["profile"] = json!({
            "id":"profile:production",
            "language":"web",
            "features":[],
            "environment":{"mode":"production"},
            "properties":{}
        });
        let mut source = common("node_upsert", 2);
        source["node"] = json!({
            "id":"file:ui",
            "kind":"file",
            "locator":"file://src/ui/page.ts",
            "display_name":"page.ts",
            "properties":{"path":"src/ui/page.ts","package_locator":"pkg:web"}
        });
        let mut target = common("node_upsert", 3);
        target["node"] = json!({
            "id":"file:data",
            "kind":"file",
            "locator":"file://src/data/internal.ts",
            "display_name":"internal.ts",
            "properties":{"path":"src/data/internal.ts","package_locator":"pkg:web"}
        });
        let evidence = json!([{
            "kind":"source",
            "extractor":"fixture",
            "extractor_version":"1",
            "path":"src/ui/page.ts",
            "start_line":1,
            "start_column":1,
            "end_line":1,
            "end_column":20,
            "properties":{}
        }]);
        let mut site = common("dependency_site", 4);
        site["site"] = json!({
            "id":"site:ui-data",
            "source":"file:ui",
            "kind":"import",
            "specifier":"../data/internal",
            "profile_id":"profile:production",
            "resolution_status":"resolved",
            "precision":"exact",
            "condition":{"op":"eq","key":"mode","value":"production"},
            "target_ids":["file:data"],
            "evidence":evidence
        });
        let mut edge = common("edge_upsert", 5);
        edge["edge"] = json!({
            "id":"edge:ui-data",
            "site_id":"site:ui-data",
            "source":"file:ui",
            "target":"file:data",
            "kind":"imports",
            "phase":"source",
            "environment":"server",
            "profile_id":"profile:production",
            "resolution_status":"resolved",
            "precision":"exact",
            "condition":{"op":"eq","key":"mode","value":"production"},
            "generated":false,
            "evidence":evidence
        });
        let coverage = json!({
            "profiles":1,
            "files_discovered":0,
            "files_analyzed":0,
            "files_skipped":0,
            "dependency_sites":1,
            "resolved":1,
            "candidates":0,
            "external":0,
            "unresolved":0,
            "unsupported_syntax":0,
            "project_code_executed":false,
            "completeness":["syntax-complete"],
            "reasons":[]
        });
        let mut profile_completed = common("profile_completed", 6);
        profile_completed["profile_id"] = json!("profile:production");
        profile_completed["coverage"] = coverage.clone();
        let mut completed = common("scan_completed", 7);
        completed["coverage"] = coverage;
        store.ingest_events(&[
            &profile,
            &source,
            &target,
            &site,
            &edge,
            &profile_completed,
            &completed,
        ])
    }

    fn policy_fixture_config() -> Result<Config> {
        let policy = serde_json::from_value(json!({
            "schema_version":"1.0",
            "rules":[{
                "id":"no-ui-data",
                "kind":"forbidden_dependency",
                "severity":"error",
                "source":{
                    "kind":"file","field":"path","match":"exact",
                    "value":"src/ui/page.ts","cardinality":"one",
                    "exclude":[],"scope":{"paths":[],"packages":[]}
                },
                "target":{
                    "kind":"file","field":"path","match":"exact",
                    "value":"src/data/internal.ts","cardinality":"one",
                    "exclude":[],"scope":{"paths":[],"packages":[]}
                },
                "profiles":{"include":[{"match":"exact","value":"profile:production"}],"exclude":[]},
                "condition":{"op":"eq","key":"mode","value":"production"},
                "precisions":["exact"],
                "resolution_statuses":["resolved"],
                "evidence":{"kinds":["source"],"minimum_spans":1,"primary_only":true}
            }],
            "suppressions":[]
        }))?;
        Ok(Config {
            policy,
            ..Config::default()
        })
    }

    #[test]
    fn promoted_scan_remains_successful_when_cache_population_fails() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let scan_id = "cache-write-failure";
        store.start_scan(scan_id, root.path(), false)?;
        ingest_empty_coverage(&mut store, scan_id)?;
        let invalid_key = CacheKey {
            layer: CacheLayer::Syntax,
            contract_version: CACHE_CONTRACT_VERSION + 1,
            key: "invalid-cache-contract".to_owned(),
            dimensions: BTreeMap::from([("fixture".to_owned(), "failure".to_owned())]),
        };
        let plan = ScanCachePlan {
            syntax: invalid_key,
            semantic: None,
            semantic_reject_reason: None,
            go_dependency_witness: crate::go_dependency_witness::compute_go_dependency_witness(
                root.path(),
                &[],
            ),
            symlink_proofs: Vec::new(),
            manifests_digest: String::new(),
        };

        let outcome = complete_scan(
            &mut store,
            scan_id,
            false,
            &Config::default(),
            Some(&plan),
            &CancellationToken::new(),
        )?;

        assert_eq!(outcome.status, "completed");
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(store.scan(scan_id)?.unwrap().status, "completed");
        assert!(store.snapshot_id_for_source("scan", scan_id)?.is_some());
        Ok(())
    }

    #[test]
    fn architecture_policy_failure_returns_result_and_does_not_promote() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let scan_id = "architecture-policy-failure";
        store.start_scan(scan_id, root.path(), false)?;
        ingest_policy_fixture(&mut store, scan_id)?;

        let outcome = complete_scan(
            &mut store,
            scan_id,
            false,
            &policy_fixture_config()?,
            None,
            &CancellationToken::new(),
        )?;

        assert_eq!(
            outcome.status, "policy_failed",
            "diagnostics: {:?}",
            outcome.diagnostics
        );
        assert_eq!(outcome.exit_code, 1);
        let policy = outcome.policy.context("policy result")?;
        assert!(policy.snapshot_id.starts_with("snapshot:sha256:"));
        assert_eq!(policy.summary.errors, 1);
        assert_eq!(policy.violations[0].rule_id, "no-ui-data");
        assert_eq!(
            policy.violations[0].dependency_path[0].edge_id,
            "edge:ui-data"
        );
        assert_eq!(policy.violations[0].evidence[0].path, "src/ui/page.ts");
        assert!(store.snapshot_id_for_source("scan", scan_id)?.is_none());
        Ok(())
    }

    #[test]
    fn architecture_policy_warning_is_reported_and_promoted() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let scan_id = "architecture-policy-warning";
        store.start_scan(scan_id, root.path(), false)?;
        ingest_policy_fixture(&mut store, scan_id)?;
        let mut config = policy_fixture_config()?;
        config.policy.rules[0].severity = crate::policy::PolicySeverity::Warning;

        let outcome = complete_scan(
            &mut store,
            scan_id,
            false,
            &config,
            None,
            &CancellationToken::new(),
        )?;

        assert_eq!(outcome.status, "completed");
        assert_eq!(outcome.exit_code, 0);
        let policy = outcome.policy.context("policy result")?;
        assert_eq!(policy.summary.warnings, 1);
        assert_eq!(
            store.snapshot_id_for_source("scan", scan_id)?.as_deref(),
            Some(policy.snapshot_id.as_str())
        );
        Ok(())
    }

    #[test]
    fn ambiguous_policy_selector_is_a_terminal_non_promoted_attempt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let scan_id = "architecture-policy-selector-error";
        store.start_scan(scan_id, root.path(), false)?;
        ingest_policy_fixture(&mut store, scan_id)?;
        let mut config = policy_fixture_config()?;
        config.policy.rules[0].source.value = "src/missing.ts".to_owned();

        let error = format!(
            "{:#}",
            complete_scan(
                &mut store,
                scan_id,
                false,
                &config,
                None,
                &CancellationToken::new(),
            )
            .unwrap_err()
        );

        assert!(error.contains("policy selector"));
        assert_eq!(store.scan(scan_id)?.context("scan")?.status, "failed");
        assert!(store.snapshot_id_for_source("scan", scan_id)?.is_none());
        Ok(())
    }

    #[test]
    fn cancellation_preempts_validation_failure_finalization() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let scan_id = "cancelled-invalid-scan";
        store.start_scan(scan_id, root.path(), false)?;
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        let outcome = complete_scan(
            &mut store,
            scan_id,
            false,
            &Config::default(),
            None,
            &cancellation,
        )?;

        assert_eq!(outcome.status, "cancelled");
        assert_eq!(outcome.exit_code, 3);
        assert_eq!(store.scan(scan_id)?.unwrap().status, "cancelled");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn late_security_preflight_failure_prevents_an_earlier_worker_launch() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let marker = temp.path().join("rust-worker-started");
        let worker = temp.path().join("rust-worker");
        std::fs::write(&worker, "#!/bin/sh\ntouch \"$1\"\n")?;
        let mut permissions = std::fs::metadata(&worker)?.permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&worker, permissions)?;

        let mut preflight_order = Vec::new();
        let preflight = preflight_workers([AdapterKind::Rust, AdapterKind::Web], |adapter| {
            preflight_order.push(adapter);
            match adapter {
                AdapterKind::Rust => {
                    let mut spec = test_worker_spec(adapter, worker.clone());
                    spec.leading_args.push(marker.clone().into_os_string());
                    Ok(spec)
                }
                AdapterKind::Web => {
                    anyhow::bail!("security policy violation: late Web manifest mismatch")
                }
                AdapterKind::Go => unreachable!("Go was not detected by this fixture"),
            }
        });

        assert_eq!(
            preflight_order,
            vec![AdapterKind::Rust, AdapterKind::Web],
            "all adapters must be located before the launch decision"
        );
        assert!(
            preflight.workers_to_run.is_empty(),
            "a security failure must discard every successfully located worker"
        );
        assert_eq!(preflight.failures.len(), 1);
        assert!(preflight.failures[0].security_violation);

        for (_, spec) in preflight.workers_to_run {
            std::process::Command::new(spec.program)
                .args(spec.leading_args)
                .status()?;
        }
        assert!(
            !marker.exists(),
            "the Rust worker must not start before late Web preflight completes"
        );
        Ok(())
    }

    #[test]
    fn non_security_preflight_failure_preserves_partial_worker_execution() {
        let preflight = preflight_workers(
            [AdapterKind::Rust, AdapterKind::Go, AdapterKind::Web],
            |adapter| match adapter {
                AdapterKind::Go => anyhow::bail!("Go worker is unavailable"),
                AdapterKind::Rust | AdapterKind::Web => {
                    Ok(test_worker_spec(adapter, PathBuf::from(adapter.name())))
                }
            },
        );

        assert_eq!(
            preflight
                .workers_to_run
                .iter()
                .map(|(adapter, _)| *adapter)
                .collect::<Vec<_>>(),
            vec![AdapterKind::Rust, AdapterKind::Web]
        );
        assert_eq!(preflight.failures.len(), 1);
        assert_eq!(preflight.failures[0].adapter, AdapterKind::Go);
        assert!(!preflight.failures[0].security_violation);
        assert_eq!(
            preflight.failures[0].kind,
            WorkerFailureKind::Launch,
            "a worker that never launched must not be reported as `other`"
        );
        assert_eq!(
            preflight.failures[0].stable_identity(),
            "worker-failure:go:launch"
        );
    }

    #[tokio::test]
    async fn empty_repository_produces_a_successful_scan() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let outcome = run_scan(
            &mut store,
            root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.status, "completed");
        assert_eq!(outcome.coverage.dependency_sites, 0);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_policy_identity_does_not_create_a_scan_attempt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let mut config = Config::default();
        config.policy.schema_version = "invalid".to_owned();

        let error = run_scan(&mut store, root.path().to_path_buf(), &config, false)
            .await
            .unwrap_err();

        assert!(
            format!("{error:#}").contains("failed to normalize health policy identity"),
            "unexpected scan error: {error:#}"
        );
        assert!(store.resolve_scan_id(None, true).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_scan_never_replaces_the_current_completed_snapshot() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        run_scan(
            &mut store,
            root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;
        let current = store.current_snapshot_id()?.context("current snapshot")?;
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        let cancelled = run_scan_with_cache_mode_and_cancellation(
            &mut store,
            root.path().to_path_buf(),
            &Config::default(),
            false,
            ScanCacheMode::Enabled,
            cancellation,
        )
        .await?;

        assert_eq!(cancelled.status, "cancelled");
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current.as_str())
        );
        assert_eq!(store.scan(&cancelled.scan_id)?.unwrap().status, "cancelled");
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_preempts_validated_cache_hit_promotion() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let config = Config::default();
        let mut store = Store::open_in_memory()?;
        run_scan(&mut store, root.clone(), &config, false).await?;
        let current = store.current_snapshot_id()?.context("current snapshot")?;
        let profile_plan = plan_repository_profiles(&root, &config, None)?.plan;
        let cache_plan = match prepare_scan_cache(&root, &config, &[], None, &profile_plan.plan_id)
        {
            ScanCachePreparation::Ready(plan) => plan,
            ScanCachePreparation::Rejected(rejection) => {
                anyhow::bail!(
                    "cache preparation unexpectedly rejected: {}",
                    rejection.reason
                )
            }
        };
        let semantic_key = cache_plan.semantic.as_ref().context("semantic cache key")?;

        store.start_scan("cancelled-cache-hit", &root, false)?;
        let hit = store
            .lookup_scan_cache(&cache_plan.syntax, semantic_key, "cancelled-cache-hit")?
            .context("validated semantic cache hit")?;
        assert_eq!(hit.snapshot_id(), current);
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        assert!(
            promote_validated_scan_cache_hit_if_active(
                &mut store,
                "cancelled-cache-hit",
                &root,
                &cache_plan,
                &hit,
                &cancellation,
            )
            .is_none()
        );
        let cancelled = cancel_scan(&mut store, "cancelled-cache-hit")?;
        assert_eq!(cancelled.status, "cancelled");
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current.as_str())
        );
        assert_eq!(
            store.snapshot_id_for_source("scan", "cancelled-cache-hit")?,
            None
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_change_at_cache_hit_precommit_never_promotes() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};

        let root = tempfile::tempdir()?;
        fs::write(root.path().join("CLAUDE.md"), "first\n")?;
        symlink("CLAUDE.md", root.path().join("WARP.md"))?;
        let root = root.path().canonicalize()?;
        let config = Config::default();
        let mut store = Store::open_in_memory()?;
        run_scan(&mut store, root.clone(), &config, false).await?;
        let current = store.current_snapshot_id()?.context("current snapshot")?;
        let profile_plan = plan_repository_profiles(&root, &config, None)?.plan;
        let cache_plan = match prepare_scan_cache(&root, &config, &[], None, &profile_plan.plan_id)
        {
            ScanCachePreparation::Ready(plan) => plan,
            ScanCachePreparation::Rejected(rejection) => {
                anyhow::bail!(
                    "cache preparation unexpectedly rejected: {}",
                    rejection.reason
                )
            }
        };
        let semantic_key = cache_plan.semantic.as_ref().context("semantic cache key")?;
        store.start_scan("changed-cache-hit", &root, false)?;
        let hit = store
            .lookup_scan_cache(&cache_plan.syntax, semantic_key, "changed-cache-hit")?
            .context("validated semantic cache hit")?;
        validate_scan_cache_hit_inputs(&root, &cache_plan).map_err(anyhow::Error::new)?;

        fs::write(root.join("CLAUDE.md"), "other\n")?;
        let promotion = promote_validated_scan_cache_hit_if_active(
            &mut store,
            "changed-cache-hit",
            &root,
            &cache_plan,
            &hit,
            &CancellationToken::new(),
        )
        .context("active promotion")?;
        let error = promotion.unwrap_err();
        assert!(error.downcast_ref::<CacheRejection>().is_some());
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(current.as_str())
        );
        assert_eq!(store.scan("changed-cache-hit")?.unwrap().status, "staging");
        assert_eq!(
            store.snapshot_id_for_source("scan", "changed-cache-hit")?,
            None
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn repository_internal_document_symlink_preserves_graph_and_cache_hits() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};

        let baseline_root = tempfile::tempdir()?;
        fs::write(baseline_root.path().join("CLAUDE.md"), "fixture\n")?;
        let linked_root = tempfile::tempdir()?;
        fs::write(linked_root.path().join("CLAUDE.md"), "fixture\n")?;
        symlink("CLAUDE.md", linked_root.path().join("WARP.md"))?;
        let mut store = Store::open_in_memory()?;

        let baseline = run_scan(
            &mut store,
            baseline_root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;
        let linked_miss = run_scan(
            &mut store,
            linked_root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;
        let linked_hit = run_scan(
            &mut store,
            linked_root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;

        assert!(
            linked_miss
                .cache_events
                .iter()
                .any(|event| { event.layer == CacheLayer::Semantic && event.outcome == "stored" })
        );
        assert!(linked_hit.cache_events.iter().any(|event| {
            event.layer == CacheLayer::Semantic
                && event.outcome == "hit"
                && event.reason == "validated"
        }));
        assert!(!linked_hit.coverage.project_code_executed);
        let baseline_graph = store.load_snapshot(&baseline.scan_id)?;
        let linked_graph = store.load_snapshot(&linked_miss.scan_id)?;
        assert_eq!(baseline_graph.profiles, linked_graph.profiles);
        assert_eq!(baseline_graph.nodes, linked_graph.nodes);
        assert_eq!(baseline_graph.sites, linked_graph.sites);
        assert_eq!(baseline_graph.edges, linked_graph.edges);
        assert_eq!(baseline_graph.evidence, linked_graph.evidence);
        assert_eq!(baseline_graph.diagnostics, linked_graph.diagnostics);
        assert_eq!(baseline_graph.file_coverage, linked_graph.file_coverage);
        assert_eq!(baseline_graph.adapter_logs, linked_graph.adapter_logs);
        assert_eq!(baseline_graph.coverage, linked_graph.coverage);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_cache_hit_with_architecture_policy_uses_worker_rescan() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};

        let root = tempfile::tempdir()?;
        fs::write(root.path().join("CLAUDE.md"), "fixture\n")?;
        symlink("CLAUDE.md", root.path().join("WARP.md"))?;
        let policy = serde_json::from_value(json!({
            "schema_version":"1.0",
            "rules":[{
                "id":"empty-forbidden-dependency",
                "kind":"forbidden_dependency",
                "severity":"warning",
                "source":{
                    "kind":"file","field":"path","match":"exact",
                    "value":"missing/source.rs","cardinality":"many",
                    "exclude":[],"scope":{"paths":[],"packages":[]}
                },
                "target":{
                    "kind":"file","field":"path","match":"exact",
                    "value":"missing/target.rs","cardinality":"many",
                    "exclude":[],"scope":{"paths":[],"packages":[]}
                },
                "profiles":{"include":[],"exclude":[]},
                "condition":{"op":"eq","key":"mode","value":"production"},
                "precisions":["exact"],
                "resolution_statuses":["resolved"],
                "evidence":{"kinds":["source"],"minimum_spans":1,"primary_only":true}
            }],
            "suppressions":[]
        }))?;
        let config = Config {
            policy,
            ..Config::default()
        };
        let mut store = Store::open_in_memory()?;

        run_scan(&mut store, root.path().to_path_buf(), &config, false).await?;
        let rescanned = run_scan(&mut store, root.path().to_path_buf(), &config, false).await?;

        assert_eq!(rescanned.status, "completed");
        assert!(rescanned.cache_events.iter().any(|event| {
            event.layer == CacheLayer::Semantic
                && event.outcome == "hit"
                && event.reason == "validated"
        }));
        assert_eq!(
            rescanned
                .cache_events
                .iter()
                .filter(|event| {
                    event.outcome == "reject"
                        && event.reason == "symlink-cache-hit-policy-requires-rescan"
                })
                .count(),
            2
        );
        assert!(!rescanned.coverage.project_code_executed);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn root_out_symlink_rejection_reports_only_its_relative_path() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};

        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let target = outside.path().join("outside.md");
        fs::write(&target, "outside\n")?;
        symlink(&target, root.path().join("WARP.md"))?;
        let mut store = Store::open_in_memory()?;

        let outcome = run_scan(
            &mut store,
            root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;

        assert_eq!(outcome.status, "completed");
        assert!(!outcome.coverage.project_code_executed);
        assert_eq!(
            outcome
                .cache_events
                .iter()
                .filter(|event| {
                    event.outcome == "reject" && event.reason == "symlink-target-outside-root"
                })
                .count(),
            2
        );
        let diagnostic = outcome
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "cache-input-rejected")
            .context("cache rejection diagnostic")?;
        assert_eq!(diagnostic.path.as_deref(), Some("WARP.md"));
        assert!(!diagnostic.message.contains(&target.display().to_string()));
        Ok(())
    }

    async fn checkpoint_scan(
        store: &mut Store,
        root: &Path,
        config: &Config,
        mode: ScanCacheMode,
    ) -> Result<(depgraph_store::GraphSnapshot, AnalysisExecutionProgress)> {
        let outcome = run_scan_with_cache_mode(store, root.to_owned(), config, false, mode).await?;
        assert_eq!(outcome.exit_code, 0, "{outcome:#?}");
        let graph = store.load_snapshot(&outcome.scan_id)?;
        assert!(!graph.nodes.is_empty() && !graph.edges.is_empty());
        Ok((graph, outcome.analysis.context("analysis progress")?))
    }

    fn assert_same_graph(a: &depgraph_store::GraphSnapshot, b: &depgraph_store::GraphSnapshot) {
        // 実行ごとに変わるスキャン情報と所要時間を含む進捗ログは比較しない。
        assert_eq!(a.nodes, b.nodes);
        assert_eq!(a.edges, b.edges);
        assert_eq!(a.sites, b.sites);
        assert_eq!(a.evidence, b.evidence);
        assert_eq!(a.profiles, b.profiles);
        assert_eq!(a.diagnostics, b.diagnostics);
        assert_eq!(a.coverage, b.coverage);
        assert_eq!(a.file_coverage, b.file_coverage);
        assert_eq!(a.profile_matrix, b.profile_matrix);
        assert_eq!(
            a.analysis_dependency_coverage,
            b.analysis_dependency_coverage
        );
    }

    fn assert_go_checkpoints(progress: &AnalysisExecutionProgress, expected: &str) {
        assert_eq!(
            progress
                .units
                .iter()
                .map(|u| (
                    u.stage.as_str(),
                    u.diagnosis
                        .as_ref()
                        .expect("checkpoint diagnosis")
                        .checkpoint
                        .as_str(),
                ))
                .collect::<Vec<_>>(),
            [
                ("syntax", expected),
                ("typed", expected),
                ("semantic", expected)
            ],
            "{progress:#?}"
        );
    }

    // ワーカーが未ビルドでも、各テストで入力の検証までは必ず行う。
    // 環境変数の設定ミスやバンドルの検証失敗は見逃さない。
    fn checkpoint_worker_available(adapter: AdapterKind) -> Result<bool> {
        match crate::worker::locate_worker(adapter) {
            Ok(_) => Ok(true),
            Err(error) if error.to_string().contains("worker is unavailable; set") => {
                eprintln!("{} ワーカー未ビルドのため実行部分のみ省略", adapter.name());
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(unix)]
    async fn check_go_scan_with_unreadable_ignored_directory(exclude: bool) -> Result<()> {
        use crate::repository_inventory::{
            go_supplemental_sources, serialize_repository_inventory,
        };
        use std::{fs, os::unix::fs::PermissionsExt};

        struct RestorePermissions(PathBuf, fs::Permissions);
        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                fs::set_permissions(&self.0, self.1.clone()).expect("restore fixture permissions");
            }
        }

        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        let private = root.join("private");
        fs::create_dir_all(&private)?;
        let git = std::process::Command::new("git")
            .current_dir(&root)
            .args(["init", "-q"])
            .output()?;
        assert_eq!(git.status.code(), Some(0), "{git:?}");
        fs::write(root.join(".gitignore"), "private/\n*.pb.go\n")?;
        fs::write(
            root.join("go.mod"),
            "module example.test/visible\n\ngo 1.26.1\n",
        )?;
        fs::write(
            root.join("main.go"),
            "package app\nfunc Run() { Generated() }\n",
        )?;
        fs::write(root.join("z.pb.go"), "package app\nfunc Generated() {}\n")?;
        fs::write(root.join("z.txt"), "data")?;
        let _restore = RestorePermissions(private.clone(), fs::metadata(&private)?.permissions());
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000))?;
        match fs::read_dir(&private) {
            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied),
            Ok(_) => eprintln!("実行権限により chmod 000 でも読み取り可能なため、通常の走査を検証"),
        }
        let mut config = Config::default();
        if exclude {
            config.scan.exclude.push("z.txt".into());
        }
        with_inventory_filter(&config, || {
            let bytes = serialize_repository_inventory(&root, &config.scan.exclude)?;
            let inventory: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(
                inventory.get("excluded_paths").cloned(),
                exclude.then(|| json!(["z.txt"]))
            );
            assert_eq!(go_supplemental_sources(&root)?, ["z.pb.go"]);
            Ok(())
        })?;
        if !checkpoint_worker_available(AdapterKind::Go)? {
            return Ok(());
        }
        let mut store = Store::open(temp.path().join("graph.sqlite"))?;
        let (_, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_eq!(progress.units.len(), 3);
        assert_eq!(
            progress.units[0]
                .diagnosis
                .as_ref()
                .expect("syntax")
                .checkpoint,
            "stored-complete"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_scan_skips_unreadable_ignored_directory_with_exclude() -> Result<()> {
        check_go_scan_with_unreadable_ignored_directory(true).await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_scan_skips_unreadable_ignored_directory_without_exclude() -> Result<()> {
        check_go_scan_with_unreadable_ignored_directory(false).await
    }

    #[tokio::test]
    async fn go_checkpoint_loads_gitignored_generated_code() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let git = std::process::Command::new("git")
            .current_dir(&root)
            .args(["init", "-q"])
            .output()?;
        assert_eq!(git.status.code(), Some(0), "{git:?}");
        std::fs::write(root.join(".gitignore"), "*.pb.go\n")?;
        std::fs::write(
            root.join("go.mod"),
            "module example.test/generated\n\ngo 1.26.1\n",
        )?;
        std::fs::write(
            root.join("main.go"),
            "package app\nfunc Run() { Generated() }\n",
        )?;
        std::fs::write(root.join("api.pb.go"), "package app\nfunc Generated() {}\n")?;
        assert!(
            !build_repository_file_inventory(&root)?
                .paths
                .iter()
                .any(|p| p == "api.pb.go")
        );
        assert_eq!(
            crate::repository_inventory::go_supplemental_sources(&root)?,
            ["api.pb.go"]
        );
        if !checkpoint_worker_available(AdapterKind::Go)? {
            return Ok(());
        }
        let mut store = Store::open(temp.path().join("graph.sqlite"))?;
        let mut config = Config::default();
        let (normal, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&progress, "stored-complete");
        config.scan.exclude = vec!["unrelated.go".into()];
        std::fs::write(
            root.join("unrelated.go"),
            "package app\nfunc Generated() {}\n",
        )?;
        let (filtered, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&progress, "stored-complete");
        assert_same_graph(&normal, &filtered);
        let (_, warm) = checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&warm, "reused-complete");
        std::fs::write(root.join("api.pb.go"), "package app\nfunc Updated() {}\n")?;
        let (changed, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let (fresh, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Disabled).await?;
        assert_ne!(filtered.nodes, fresh.nodes);
        assert!(
            !progress
                .units
                .iter()
                .any(|u| u.reused && matches!(u.stage.as_str(), "typed" | "semantic")),
            "{progress:#?}"
        );
        assert_same_graph(&changed, &fresh);
        Ok(())
    }

    #[tokio::test]
    async fn go_checkpoint_excludes_hidden_sources_even_after_an_edit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        std::fs::write(
            root.join("go.mod"),
            "module example.test/visible\n\ngo 1.26.1\n",
        )?;
        std::fs::write(
            root.join("main.go"),
            "package app\nimport _ \"embed\"\n//go:embed data/*.txt\nvar data string\nfunc Kept() {}\nfunc Run() { Kept() }\n",
        )?;
        std::fs::create_dir(root.join("data"))?;
        std::fs::write(root.join("data/keep.txt"), "kept")?;
        std::fs::write(root.join("data/hide.txt"), "hidden")?;
        std::fs::write(root.join("hide.go"), "package app\nfunc Hidden() {}\n")?;
        let mut config = Config::default();
        config.scan.exclude = vec!["data/h*.txt".into()];
        ScanOptions {
            exclude: vec!["hide.go".into()],
            profiles: vec![],
        }
        .apply(&mut config)?;
        let inventory: serde_json::Value = with_inventory_filter(&config, || {
            let bytes = crate::repository_inventory::serialize_repository_inventory(
                &root,
                &config.scan.exclude,
            )?;
            Ok(serde_json::from_slice(&bytes)?)
        })?;
        assert_eq!(
            inventory["paths"],
            json!(["data/keep.txt", "go.mod", "main.go"])
        );
        assert_eq!(
            inventory["excluded_paths"],
            json!(["data/hide.txt", "hide.go"])
        );
        if !checkpoint_worker_available(AdapterKind::Go)? {
            return Ok(());
        }
        let mut store = Store::open(temp.path().join("graph.sqlite"))?;
        let (first, cold) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&cold, "stored-complete");
        // 除外した関数を同名に変えても、読み込まなければ二重定義にはならない。
        std::fs::write(root.join("hide.go"), "package app\nfunc Kept() {}\n")?;
        std::fs::remove_file(root.join("data/hide.txt"))?;
        let (cached, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&progress, "reused-complete");
        let (verified, verification) = crate::analysis_execution::TEST_VERIFY_CHECKPOINTS
            .scope(
                true,
                checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled),
            )
            .await?;
        assert_go_checkpoints(&verification, "verified-equal");
        let (fresh, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Disabled).await?;
        assert_same_graph(&verified, &fresh);
        assert_same_graph(&cached, &fresh);
        assert_same_graph(&first, &fresh);
        assert!(!serde_json::to_string(&cached.nodes)?.contains("Hidden"));
        assert!(!serde_json::to_string(&cached.nodes)?.contains("hide.txt"));
        assert!(serde_json::to_string(&cached.nodes)?.contains("keep.txt"));
        Ok(())
    }

    async fn check_go_embed_cache(
        directive: &str,
        ignored: &str,
        generated: &str,
        exclude: &[&str],
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        let generated_path = root.join(generated);
        let data = generated_path.parent().context("data directory")?;
        std::fs::create_dir_all(data)?;
        let git = std::process::Command::new("git")
            .current_dir(&root)
            .args(["init", "-q"])
            .output()?;
        assert_eq!(git.status.code(), Some(0), "{git:?}");
        std::fs::write(root.join(".gitignore"), ignored)?;
        std::fs::write(
            root.join("go.mod"),
            "module example.test/embedded\n\ngo 1.26.1\n",
        )?;
        std::fs::write(
            root.join("main.go"),
            format!(
                "package app\nimport \"embed\"\n//go:embed {directive}\nvar Data embed.FS\nfunc Run() {{}}\n"
            ),
        )?;
        std::fs::write(data.join("keep.txt"), "kept")?;
        std::fs::write(data.join("hide.txt"), "hidden")?;
        let mut config = Config::default();
        config.scan.exclude = exclude.iter().map(|&path| path.to_owned()).collect();
        assert!(
            !build_repository_file_inventory(&root)?
                .paths
                .iter()
                .any(|path| path == generated)
        );
        if !checkpoint_worker_available(AdapterKind::Go)? {
            return Ok(());
        }
        let mut store = Store::open(temp.path().join("graph.sqlite"))?;
        let mut previous =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&previous.1, "stored-complete");
        for content in [Some("one"), Some("changed"), None] {
            match content {
                Some(content) => std::fs::write(&generated_path, content)?,
                None => std::fs::remove_file(&generated_path)?,
            }
            let cached =
                checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
            let (fresh, _) =
                checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Disabled).await?;
            assert_same_graph(&cached.0, &fresh);
            assert_ne!(cached.0.nodes, previous.0.nodes, "{content:?}");
            let locators = serde_json::to_string(&fresh.nodes)?;
            assert_eq!(locators.contains(generated), content.is_some());
            assert!(locators.contains("keep.txt"));
            assert_eq!(locators.contains("hide.txt"), exclude.is_empty());
            previous = cached;
        }
        // 入力が変わらなければ再利用し、除外したデータの変更では作り直さない。
        if !exclude.is_empty() {
            std::fs::write(data.join("hide.txt"), "hidden and edited")?;
        }
        let (_, warm) = checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_go_checkpoints(&warm, "reused-complete");
        Ok(())
    }

    #[tokio::test]
    async fn go_checkpoint_follows_ignored_embed_data() -> Result<()> {
        check_go_embed_cache(
            "data/*.txt",
            "data/generated.txt\n",
            "data/generated.txt",
            &[],
        )
        .await
    }

    #[tokio::test]
    async fn go_checkpoint_follows_ignored_embed_data_with_exclusions() -> Result<()> {
        check_go_embed_cache(
            "data/*.txt",
            "data/generated.txt\ndata/hide.txt\n",
            "data/generated.txt",
            &["data/hide.txt"],
        )
        .await
    }

    #[tokio::test]
    async fn go_checkpoint_follows_embed_data_in_generated_directories() -> Result<()> {
        check_go_embed_cache(
            "all:target",
            "target/\n",
            "target/nested/.generated.txt",
            &["target/nested/hide.txt"],
        )
        .await
    }

    #[tokio::test]
    async fn go_checkpoint_never_reuses_embedded_store_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir_all(root.join("data"))?;
        std::fs::write(root.join(".gitignore"), "data/\n")?;
        std::fs::write(
            root.join("go.mod"),
            "module example.test/embedded\n\ngo 1.26.1\n",
        )?;
        std::fs::write(
            root.join("main.go"),
            "package app\nimport \"embed\"\n//go:embed data/*.json\nvar Data embed.FS\n",
        )?;
        let status = root.join("data/graph.sqlite.daemon-status.json");
        std::fs::write(&status, "{}")?;
        assert_eq!(
            build_repository_file_inventory(&root)?.paths,
            [".gitignore", "go.mod", "main.go"]
        );
        if !checkpoint_worker_available(AdapterKind::Go)? {
            return Ok(());
        }
        let mut store = Store::open(root.join("data/graph.sqlite"))?;
        let config = Config::default();
        let (before, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        std::fs::write(&status, r#"{"state":"changed"}"#)?;
        let (cached, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let (fresh, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Disabled).await?;
        assert_ne!(before.nodes, fresh.nodes);
        assert_same_graph(&cached, &fresh);
        Ok(())
    }

    #[tokio::test]
    async fn web_checkpoint_follows_git_origin_after_an_edit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        std::fs::create_dir(&root)?;
        let git = |args: &[&str]| -> Result<()> {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()?;
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            Ok(())
        };
        git(&["init", "-q"])?;
        git(&["remote", "add", "origin", "https://example.test/one.git"])?;
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"visible","private":true}"#,
        )?;
        std::fs::write(root.join("a.ts"), "export function run() { return 1; }\n")?;
        std::fs::write(root.join("b.ts"), "import { run } from './a'; run();\n")?;
        assert_eq!(
            build_repository_file_inventory(&root)?.paths,
            ["a.ts", "b.ts", "package.json"]
        );
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let config = Config::default();
        let mut store = Store::open(temp.path().join("graph.sqlite"))?;
        let (first, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let (_, warm) = checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert!(
            warm.units.iter().any(|u| u.stage == "semantic" && u.reused),
            "{warm:#?}"
        );
        git(&[
            "remote",
            "set-url",
            "origin",
            "https://example.test/two.git",
        ])?;
        let (cached, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let (fresh, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Disabled).await?;
        assert_ne!(first.nodes, fresh.nodes);
        assert_ne!(first.edges, fresh.edges);
        assert_same_graph(&cached, &fresh);
        assert!(
            progress
                .units
                .iter()
                .any(|u| u.stage == "semantic" && !u.reused)
        );
        Ok(())
    }

    /// A repository of two Web files and an empty store beside it.
    fn web_project(directory: &Path) -> Result<(PathBuf, Store)> {
        let root = directory.join("project");
        std::fs::create_dir(&root)?;
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"repeated","private":true}"#,
        )?;
        std::fs::write(root.join("a.ts"), "export function run() { return 1; }\n")?;
        std::fs::write(root.join("b.ts"), "import { run } from './a'; run();\n")?;
        Ok((root, Store::open(directory.join("graph.sqlite"))?))
    }

    #[tokio::test]
    async fn an_unchanged_web_scan_keeps_the_stored_snapshot() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = web_project(temp.path())?;
        let config = Config::default();
        let (first, cold) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let snapshot = store.current_snapshot_id()?.context("no snapshot")?;
        let first_coverage = store.analysis_coverage(&first.scan.id)?;
        assert!(
            first_coverage
                .as_ref()
                .is_some_and(|coverage| coverage.semantic_complete_units > 0),
            "{first_coverage:?}"
        );
        for _ in 0..2 {
            let again = run_scan(&mut store, root.clone(), &config, false).await?;
            assert_eq!(again.status, "completed");
            assert_same_graph(&store.load_snapshot(&again.scan_id)?, &first);
            assert_eq!(again.coverage, first.coverage);
            assert_eq!(again.diagnostics, first.diagnostics);
            assert_eq!(again.analysis_coverage, first_coverage);
            assert_eq!(store.analysis_coverage(&again.scan_id)?, first_coverage);
            let units = again.analysis.context("no analysis")?.units;
            assert_eq!(units.len(), cold.units.len());
            for (unit, before) in units.iter().zip(&cold.units) {
                assert!(unit.reused);
                assert_eq!(unit.protocol_events, before.protocol_events);
                let worker_facts = |unit: &AnalysisUnitProgress| {
                    let diagnosis = unit.diagnosis.clone()?;
                    Some((diagnosis.worker, diagnosis.examples))
                };
                assert_eq!(worker_facts(unit), worker_facts(before));
                let reasons = unit
                    .diagnosis
                    .as_ref()
                    .map(|it| it.rerun_reasons.as_slice());
                assert_eq!(reasons, Some(&[][..]));
                let mut loader = before.loader.clone();
                loader.remove(crate::analysis_execution::WORKER_PEAK_MEMORY_KEY);
                assert_eq!(unit.loader, loader);
            }
            assert_eq!(store.current_snapshot_id()?, Some(snapshot.clone()));
        }

        std::fs::write(root.join("a.ts"), "export function run() { return 2; }\n")?;
        let (edited, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_ne!(store.current_snapshot_id()?, Some(snapshot));
        let (fresh, _) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Disabled).await?;
        assert_same_graph(&edited, &fresh);
        Ok(())
    }

    #[tokio::test]
    async fn a_result_that_differs_after_all_is_stored_with_those_held_back() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = web_project(temp.path())?;
        let config = Config::default();
        let (first, cold) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let snapshot = store.current_snapshot_id()?.context("no snapshot")?;
        let checkpoints = UnitCheckpointStore::open(
            &store.database_path().context("no store file")?,
            config.scan.max_protocol_bytes,
        )?;
        let mut record =
            serde_json::to_value(checkpoints.read_completed_scan().context("no record")?)?;
        let last = &cold.units.last().context("no unit")?.unit_id;
        assert!(
            record["results"]
                .as_object()
                .is_some_and(|all| all.len() > 1)
        );
        record["results"][last] = json!("another result");
        // Its checkpoint is read, and those before it are not at first.
        let checkpoints_known = record["checkpoints"].as_object_mut();
        let checkpoints_known = checkpoints_known.context("no checkpoint is known")?;
        assert!(checkpoints_known.remove(last).is_some());
        assert!(!checkpoints_known.is_empty());
        checkpoints.write_completed_scan(&serde_json::from_value(record)?)?;

        let (again, progress) =
            checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_same_graph(&again, &first);
        assert!(progress.units.iter().all(|unit| unit.reused));
        let stored_again = store.current_snapshot_id()?.context("no snapshot")?;
        assert_ne!(stored_again, snapshot);
        // The scan noted its own results, so the next one repeats it.
        checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        assert_eq!(store.current_snapshot_id()?, Some(stored_again));
        Ok(())
    }

    /// A repository of a dozen TypeScript files in a row and a Python module.
    fn chain_project(directory: &Path) -> Result<(PathBuf, Store)> {
        let (root, store) = web_project(directory)?;
        for index in 1..12 {
            let before = index - 1;
            let source = format!(
                "import {{ f{before} }} from './f{before}';\n\
                 export function f{index}() {{ return f{before}(); }}\n"
            );
            std::fs::write(root.join(format!("f{index}.ts")), source)?;
        }
        std::fs::write(root.join("f0.ts"), "export function f0() { return 1; }\n")?;
        std::fs::write(
            root.join("tool.py"),
            "import json\n\ndef run():\n    return json.dumps(1)\n",
        )?;
        Ok((root, store))
    }

    /// Scans the changed repository into `store` and into a new Store, and
    /// answers whether the first scan updated a copy of the stored graph.
    async fn scan_as_if_first(store: &mut Store, root: &Path, config: &Config) -> Result<bool> {
        let updated = crate::repeated_scan::updated_copies();
        let (graph, _) = checkpoint_scan(store, root, config, ScanCacheMode::Enabled).await?;
        let is_updated = crate::repeated_scan::updated_copies() > updated;
        let temp = tempfile::tempdir()?;
        let mut fresh = Store::open(temp.path().join("fresh.sqlite"))?;
        let (expected, _) =
            checkpoint_scan(&mut fresh, root, config, ScanCacheMode::Enabled).await?;
        assert_same_graph(&graph, &expected);
        Ok(is_updated)
    }

    #[tokio::test]
    async fn a_scan_cancelled_before_it_updates_the_copy_stores_no_result() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = chain_project(temp.path())?;
        let config = Config::default();
        checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let snapshot = store.current_snapshot_id()?;
        std::fs::write(root.join("tool.py"), "def run():\n    return 2\n")?;

        crate::repeated_scan::cancel_next_update();
        let mode = ScanCacheMode::Enabled;
        let outcome =
            run_scan_with_cache_mode(&mut store, root.clone(), &config, false, mode).await?;
        assert_eq!(outcome.status, "cancelled");
        let units = outcome.analysis.context("analysis progress")?.units;
        assert!(units.iter().any(|unit| unit.adapter == "python"));
        assert!(units.iter().all(|unit| unit.status == "cancelled"));
        let ledger = store.analysis_units(&outcome.scan_id)?;
        assert_eq!(ledger.len(), units.len());
        assert!(ledger.iter().all(|unit| unit.status == "cancelled"));
        let graph = store.load_snapshot(&outcome.scan_id)?;
        assert_eq!((graph.nodes.len(), graph.sites.len()), (0, 0));
        assert_eq!(store.current_snapshot_id()?, snapshot);

        assert!(scan_as_if_first(&mut store, &root, &config).await?);
        Ok(())
    }

    #[tokio::test]
    async fn a_scan_after_an_edit_stores_the_graph_of_a_first_scan() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = chain_project(temp.path())?;
        let config = Config::default();
        checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let edits = [
            ("notes.txt", Some("no source"), true),
            (
                "f11.ts",
                Some("import { f3 } from './f3';\nexport const f11 = () => f3();\n"),
                true,
            ),
            // The other results name the files of their project.
            ("new.ts", Some("import { f5 } from './f5'; f5();\n"), false),
            ("new.ts", None, false),
            (
                "tool.py",
                Some("import os\n\ndef run():\n    return os.getcwd()\n"),
                true,
            ),
            (
                "f7.ts",
                Some("import { f6 } from './f6'; export function f7( {\n"),
                true,
            ),
            (
                "f7.ts",
                Some("import { f6 } from './f6';\nexport function f7() { return f6(); }\n"),
                true,
            ),
        ];
        for (file, text, updates_copy) in edits {
            let path = root.join(file);
            match text {
                Some(text) => std::fs::write(path, text)?,
                None => std::fs::remove_file(path)?,
            }
            assert_eq!(
                scan_as_if_first(&mut store, &root, &config).await?,
                updates_copy,
                "{file}: {text:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_scan_that_cannot_update_the_stored_graph_stores_its_own() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = chain_project(temp.path())?;
        let mut config = Config::default();
        checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;

        // Most of the graph is new.
        for index in 0..12 {
            std::fs::write(root.join(format!("f{index}.ts")), "export {};\n")?;
        }
        assert!(!scan_as_if_first(&mut store, &root, &config).await?);

        // What the changed units returned before is lost.
        std::fs::write(root.join("f0.ts"), "export const f0 = 1;\n")?;
        let store_path = store.database_path().context("no store file")?;
        let checkpoints = UnitCheckpointStore::open(&store_path, config.scan.max_protocol_bytes)?;
        let mut record =
            serde_json::to_value(checkpoints.read_completed_scan().context("no record")?)?;
        record["checkpoints"] = json!({});
        record["stored_results"] = json!({});
        checkpoints.write_completed_scan(&serde_json::from_value(record)?)?;
        assert!(!scan_as_if_first(&mut store, &root, &config).await?);

        // Another configuration can make another graph of the same results.
        config.scan.max_stderr_bytes -= 1;
        assert!(!scan_as_if_first(&mut store, &root, &config).await?);
        Ok(())
    }

    #[test]
    fn the_checkpoint_of_a_rejected_result_is_removed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let checkpoints = UnitCheckpointStore::open(&temp.path().join("s.db"), 1 << 20)?;
        let stream = [
            json!({"event": "scan_started"}),
            json!({"event": "scan_completed"}),
        ];
        let store = |unit_id: &str| -> Result<(String, Arc<KnownCheckpoint>)> {
            let events = checkpoints
                .store_result("scan", unit_id, &WorkerEvents::from(stream.to_vec()))?
                .context("the result was not stored")?;
            let note = serde_json::from_value(json!({"events": events, "is_partial": false}))?;
            Ok((unit_id.to_owned(), Arc::new(note)))
        };
        let notes = CheckpointNotes::from([store("taken")?, store("new")?, store("reused")?]);
        let unit = |unit_id: &str, reused: bool| -> Result<AnalysisUnitProgress> {
            Ok(serde_json::from_value(json!({
                "unit_id": unit_id, "adapter": "web", "status": "completed", "reused": reused,
                "diagnosis": {"checkpoint": "stored-complete"},
            }))?)
        };
        let mut units = [
            unit("taken", true)?,
            unit("new", false)?,
            unit("reused", true)?,
            unit("no checkpoint", false)?,
        ];
        let failures = ["new", "reused", "no checkpoint"];
        let failures = failures.map(|unit_id| (unit_id.to_owned(), "conflict".to_owned()));
        note_rejected_results(&mut units, &failures.into(), &notes, Some(&checkpoints));

        let outcome = |unit: &AnalysisUnitProgress| {
            let diagnosis = unit.diagnosis.clone().unwrap_or_default();
            (unit.status.clone(), unit.reused, diagnosis.checkpoint)
        };
        let expected = |status: &str, reused, checkpoint: &str| {
            (status.to_owned(), reused, checkpoint.to_owned())
        };
        assert_eq!(
            units.each_ref().map(outcome),
            [
                expected("completed", true, "stored-complete"),
                expected("failed", false, "not-stored:ingestion-failed"),
                expected("failed", false, "not-stored:ingestion-failed"),
                expected("failed", false, "stored-complete"),
            ]
        );
        let is_kept = |unit_id: &str| checkpoints.contains(&notes[unit_id].events.key);
        assert_eq!(
            ["taken", "new", "reused"].map(is_kept),
            [true, false, false]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_scan_that_fails_prunes_the_checkpoints_too() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = web_project(temp.path())?;
        let config = Config::default();
        checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let path = store.database_path().context("no store file")?;
        let base = path.with_file_name(".depgraph");
        let stores = std::fs::read_dir(base.join("analysis-checkpoints-v1"))?;
        let directory = stores.last().context("no checkpoint directory")??.path();
        let checkpoints = || -> Result<usize> { Ok(std::fs::read_dir(&directory)?.count()) };
        for index in 0..5_000 {
            std::fs::write(directory.join(format!("{index}.json")), "{}")?;
        }
        rusqlite::Connection::open(&path)?.execute_batch(
            // The logs come after all units of a scan that repeats another one.
            "CREATE TRIGGER fail_log BEFORE INSERT ON adapter_logs
             BEGIN SELECT RAISE(ABORT, 'no log is taken'); END",
        )?;
        assert!(checkpoints()? > 5_000);
        let scan = checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await;
        let error = scan.err().context("the scan has not failed")?;
        assert!(
            format!("{error:#}").contains("no log is taken"),
            "{error:#}"
        );
        assert!(checkpoints()? < 5_000);
        Ok(())
    }

    #[tokio::test]
    async fn a_strict_scan_judges_the_graph_that_it_repeats() -> Result<()> {
        if !checkpoint_worker_available(AdapterKind::Web)? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let (root, mut store) = web_project(temp.path())?;
        std::fs::write(
            root.join("b.ts"),
            "import { run } from './missing'; run();\n",
        )?;
        let config = Config::default();
        checkpoint_scan(&mut store, &root, &config, ScanCacheMode::Enabled).await?;
        let snapshot = store.current_snapshot_id()?;
        let outcome =
            run_scan_with_cache_mode(&mut store, root, &config, true, ScanCacheMode::Enabled)
                .await?;
        assert_eq!(outcome.status, "policy_failed", "{outcome:#?}");
        assert!(outcome.coverage.unresolved > 0);
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "strict-policy")
        );
        assert_eq!(store.current_snapshot_id()?, snapshot);
        Ok(())
    }

    #[tokio::test]
    async fn repeated_and_cross_checkout_scans_use_validated_semantic_cache() -> Result<()> {
        let first_root = tempfile::tempdir()?;
        let second_root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let first = run_scan(
            &mut store,
            first_root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;
        assert!(
            first
                .cache_events
                .iter()
                .any(|event| { event.layer == CacheLayer::Semantic && event.outcome == "miss" })
        );
        assert!(
            first
                .cache_events
                .iter()
                .any(|event| { event.layer == CacheLayer::Semantic && event.outcome == "stored" })
        );

        let second = run_scan(
            &mut store,
            second_root.path().to_path_buf(),
            &Config::default(),
            false,
        )
        .await?;
        assert!(second.cache_events.iter().any(|event| {
            event.layer == CacheLayer::Semantic
                && event.outcome == "hit"
                && event.reason == "validated"
        }));

        let uncached = run_scan_with_cache_mode(
            &mut store,
            second_root.path().to_path_buf(),
            &Config::default(),
            false,
            ScanCacheMode::Disabled,
        )
        .await?;
        assert!(uncached.cache_events.iter().any(|event| {
            event.layer == CacheLayer::Semantic
                && event.outcome == "reject"
                && event.reason == "disabled-by-request"
        }));

        let first_graph = store.load_snapshot(&first.scan_id)?;
        let second_graph = store.load_snapshot(&second.scan_id)?;
        let uncached_graph = store.load_snapshot(&uncached.scan_id)?;
        assert_eq!(first_graph.profiles, second_graph.profiles);
        assert_eq!(first_graph.nodes, second_graph.nodes);
        assert_eq!(first_graph.sites, second_graph.sites);
        assert_eq!(first_graph.edges, second_graph.edges);
        assert_eq!(first_graph.evidence, second_graph.evidence);
        assert_eq!(first_graph.diagnostics, second_graph.diagnostics);
        assert_eq!(first_graph.coverage, second_graph.coverage);
        assert_eq!(first_graph.profiles, uncached_graph.profiles);
        assert_eq!(first_graph.nodes, uncached_graph.nodes);
        assert_eq!(first_graph.sites, uncached_graph.sites);
        assert_eq!(first_graph.edges, uncached_graph.edges);
        assert_eq!(first_graph.evidence, uncached_graph.evidence);
        assert_eq!(first_graph.diagnostics, uncached_graph.diagnostics);
        assert_eq!(first_graph.coverage, uncached_graph.coverage);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn filesystem_root_is_rejected_before_a_scan_is_started() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let error = run_scan(&mut store, PathBuf::from("/"), &Config::default(), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("security policy"));
        assert_eq!(store.latest_attempt_id()?, None);
        Ok(())
    }

    #[tokio::test]
    async fn panicking_worker_task_is_attributed_to_its_adapter() {
        let mut join_set = JoinSet::<WorkerOutput>::new();
        let task = join_set.spawn(async { panic!("web worker panic fixture") });
        let mut task_adapters = BTreeMap::from([(task.id(), AdapterKind::Web)]);

        let error = join_set
            .join_next_with_id()
            .await
            .expect("worker task should complete")
            .expect_err("worker task should panic");

        assert_eq!(
            task_adapter(&mut task_adapters, error.id()),
            AdapterKind::Web
        );
        assert_eq!(
            classify_worker_task_failure(&error),
            WorkerFailureKind::TaskPanic
        );
        assert!(task_adapters.is_empty());
    }

    #[test]
    fn rust_syntax_only_fallback_is_a_strict_policy_violation() {
        let config = Config::default();
        for reason in ["rust-hir-memory-budget", "rust-hir-worker-exit"] {
            let mut coverage = CoverageRecord::default();
            coverage.reasons.push(reason.into());
            assert!(violates_strict_policy(&coverage, &config), "{reason}");
        }
    }

    #[test]
    fn rust_syntax_only_retry_requests_the_flag_and_never_reuses_checkpoints() {
        let mut spec = test_worker_spec(AdapterKind::Rust, PathBuf::from("/bin/rust-worker"));
        spec.leading_args.push("--existing".into());
        let retry = RustSyntaxOnlyRetry {
            request: Some(json!({"unit": "rust:repository"})),
            spec,
        };

        let item = retry.work_item("rust:repository", "syntax-only");

        assert_eq!(item.unit_id, "rust:repository");
        assert!(item.checkpoint_key.is_none());
        assert_eq!(item.request, Some(json!({"unit": "rust:repository"})));
        assert_eq!(
            item.spec.leading_args,
            vec![
                std::ffi::OsString::from("--existing"),
                "--hir-mode".into(),
                "syntax-only".into()
            ]
        );
    }

    #[test]
    fn rust_hir_backend_failure_is_a_strict_policy_violation() {
        let config = Config::default();
        let mut coverage = CoverageRecord::default();
        assert!(!violates_strict_policy(&coverage, &config));

        coverage.reasons.push("rust-hir-backend-failure".into());
        assert!(violates_strict_policy(&coverage, &config));
    }

    fn deferred_prefix(
        root: &Path,
        sequence: u64,
        node_id: &str,
    ) -> Result<DeferredAnalysisFailure> {
        let common = |event: &str, seq: u64| {
            json!({
                "event":event,"protocol_version":"1.0","scan_id":"partial-scan",
                "adapter":"go","adapter_version":"0.1.0","seq":seq
            })
        };
        let mut started = common("scan_started", 1);
        started["root"] = json!(root);
        started["project_code_executed"] = json!(false);
        started["safe_mode"] = json!(true);
        let mut profile = common("profile_declared", 2);
        profile["profile"] = json!({
            "id":"go:test","language":"go","features":[],"environment":{},"properties":{}
        });
        let mut node = common("node_upsert", 3);
        node["node"] = json!({
            "id":node_id,"kind":"file","locator":format!("file://{node_id}.go"),"properties":{}
        });
        DeferredAnalysisFailure::stage(
            sequence,
            WorkerOutput {
                adapter: AdapterKind::Go,
                events: vec![started, profile, node].into(),
                stderr: String::new(),
                stderr_truncated: false,
                error: Some("worker resource limit".to_owned()),
                failure_kind: Some(WorkerFailureKind::MemoryLimit),
                security_violation: false,
                peak_memory_bytes: None,
            },
        )
    }

    #[test]
    fn deferred_prefixes_survive_execution_errors_in_ingestion_order() -> Result<()> {
        for execution_failed in [false, true] {
            let root = tempfile::tempdir()?;
            let mut store = Store::open_in_memory()?;
            store.start_scan("partial-scan", root.path(), false)?;
            let deferred = std::sync::Mutex::new(BTreeMap::from([
                ("z-first".into(), deferred_prefix(root.path(), 0, "first")?),
                (
                    "m-superseded".into(),
                    deferred_prefix(root.path(), 1, "superseded")?,
                ),
                (
                    "a-replacement".into(),
                    deferred_prefix(root.path(), 2, "last")?,
                ),
            ]));
            lock_failures(&deferred).remove("m-superseded");
            let execution = if execution_failed {
                Err(anyhow::anyhow!("replacement inventory failed"))
            } else {
                Ok(42)
            };
            let mut restored = Vec::new();
            let mut upserts = BTreeMap::new();
            let result = restore_deferred_analysis_failures(execution, &deferred, |id, output| {
                restored.push(id.to_owned());
                let error = ingest_worker_output(
                    &mut store,
                    "partial-scan",
                    output,
                    Some(&mut upserts),
                    None,
                    None,
                    None,
                )
                .unwrap_err();
                assert!(error.to_string().contains("worker resource limit"));
                Ok(false)
            });
            if execution_failed {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "replacement inventory failed"
                );
            } else {
                assert_eq!(result?, 42);
            }
            assert_eq!(restored, ["z-first", "a-replacement"]);
            assert!(lock_failures(&deferred).is_empty());
            let nodes = store
                .load_snapshot("partial-scan")?
                .nodes
                .into_iter()
                .map(|node| node.id)
                .collect::<Vec<_>>();
            assert_eq!(nodes, ["first", "last"]);
        }
        Ok(())
    }

    #[test]
    fn deferred_prefix_restore_failure_does_not_discard_later_prefixes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let corrupt = deferred_prefix(root.path(), 0, "corrupt")?;
        corrupt.events.as_file().set_len(0)?;
        let deferred = std::sync::Mutex::new(BTreeMap::from([
            ("corrupt".into(), corrupt),
            ("kept".into(), deferred_prefix(root.path(), 1, "kept")?),
        ]));
        let mut restored = Vec::new();
        let error = restore_deferred_analysis_failures::<()>(
            Err(anyhow::anyhow!("ledger update failed")),
            &deferred,
            |id, output| {
                restored.push((
                    id.to_owned(),
                    output.events.to_values()[2]["node"]["id"].clone(),
                ));
                Ok(false)
            },
        )
        .unwrap_err();
        let detail = format!("{error:#}");
        assert!(detail.contains("ledger update failed"));
        assert!(detail.contains("restore partial analysis result for corrupt"));
        assert_eq!(restored, [("kept".to_owned(), json!("kept"))]);
        assert!(lock_failures(&deferred).is_empty());
        Ok(())
    }

    /// The stream of a Go source batch with `nodes` nodes, each with a site, an
    /// edge and a diagnostic. It names its profile by the wire ID.
    fn batch_stream(nodes: std::ops::Range<usize>) -> Vec<Value> {
        let logical = depgraph_protocol::stable_id_from_value(
            "profile",
            &json!({
                "kind":"profile","workspace":"go-analysis-unit-v2-logical",
                "parts":["go:base","unit","typed"],
            }),
        );
        let evidence = json!([{
            "kind":"syntax","extractor":"test","extractor_version":"1","path":"a.go",
            "start_line":1,"start_column":1,"end_line":1,"end_column":2,"properties":{}
        }]);
        let shared = json!({
            "source":"file:0","profile_id":"go:wire","resolution_status":"resolved",
            "precision":"exact","condition":{"all":[]},"evidence":evidence,"properties":{},
        });
        let with = |fields: Value| {
            let mut record = shared.clone();
            let fields = fields.as_object().cloned().unwrap_or_default();
            record.as_object_mut().expect("an object").extend(fields);
            record
        };
        let mut graph = Vec::new();
        graph.extend(nodes.clone().map(|number| {
            ("node_upsert", "node", json!({
                "id":format!("file:{number}"),"kind":"file","locator":format!("file://{number}.go"),
                "properties":{"profile_ids":["go:wire"]}
            }))
        }));
        graph.extend(nodes.clone().map(|number| {
            (
                "dependency_site",
                "site",
                with(json!({
                    "id":format!("site:{number}"),"kind":"import","specifier":"x",
                    "target_ids":[format!("file:{number}")],"reason":null
                })),
            )
        }));
        graph.extend(nodes.clone().map(|number| {
            (
                "edge_upsert",
                "edge",
                with(json!({
                    "id":format!("edge:{number}"),"site_id":format!("site:{number}"),
                    "target":format!("file:{number}"),"kind":"imports","phase":"source",
                    "environment":"host","generated":false
                })),
            )
        }));
        // Some come more than once.
        graph.extend(nodes.map(|number| number * 7 % 31).map(|number| {
            (
                "diagnostic",
                "diagnostic",
                json!({
                    "id":format!("diagnostic:{number}"),"severity":"warning","code":"c",
                    "message":format!("message {number}"),"profile_id":"go:wire"
                }),
            )
        }));
        let coverage = json!({
            "files_discovered":0,"files_analyzed":0,"files_skipped":0,"dependency_sites":0,
            "resolved":0,"candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,
            "project_code_executed":false,"completeness":["syntax-complete"],"reasons":[]
        });
        let profile = json!({
            "id":"go:wire","language":"go","features":[],"environment":{},"properties":{
                "analysis_unit_contract":"depgraph-analysis-unit-v2","analysis_unit_id":"unit",
                "analysis_unit_root":".","analysis_stage":"typed","analysis_chunk_id":"chunk",
                "analysis_base_profile_id":"go:base","analysis_logical_profile_id":logical,
            }
        });
        let mut events = vec![
            json!({"event":"scan_started","root":"/fixture","project_code_executed":false}),
            json!({"event":"profile_declared","profile":profile}),
        ];
        events.extend(graph.into_iter().map(|(name, key, record)| {
            let mut event = json!({"event":name});
            event[key] = record;
            event
        }));
        events.push(json!({
            "event":"profile_completed","profile_id":"go:wire","coverage":coverage.clone()
        }));
        events.push(json!({"event":"scan_completed","coverage":coverage}));
        for (seq, event) in events.iter_mut().enumerate() {
            for (key, value) in [
                ("protocol_version", json!("1.0")),
                ("scan_id", json!("scan")),
                ("adapter", json!("go")),
                ("adapter_version", json!("0.1.0")),
                ("seq", json!(seq + 1)),
            ] {
                event[key] = value;
            }
        }
        events
    }

    fn output_of(events: impl Into<WorkerEvents>) -> WorkerOutput {
        WorkerOutput {
            events: events.into(),
            stderr: "worker log".into(),
            ..WorkerOutput::empty(AdapterKind::Go)
        }
    }

    /// What the Store holds of a scan in progress.
    fn stored(store: &Store) -> Result<Value> {
        let mut snapshot = serde_json::to_value(store.load_snapshot("scan")?)?;
        snapshot["scan"]["started_at"] = Value::Null;
        Ok(snapshot)
    }

    #[test]
    fn a_result_stored_ahead_is_stored_like_a_complete_one() -> Result<()> {
        let after_an_earlier_result = || -> Result<(Store, IngestedResults)> {
            let mut store = Store::open_in_memory()?;
            store.start_scan("scan", Path::new("/fixture"), false)?;
            let mut ingested = IngestedResults::default();
            let earlier = output_of(batch_stream(0..3));
            ingest_unit_output(&mut store, "scan", earlier, &mut ingested, None)?;
            Ok((store, ingested))
        };
        let values = batch_stream(0..200);
        let mut conflict = values.clone();
        conflict[3]["node"]["locator"] = json!("file://elsewhere.go");
        let failure = WorkerEvents::from(values[..100].to_vec());
        let conflict = WorkerEvents::from(conflict);
        let first_try = WorkerEvents::from(values.clone());
        let second_try = WorkerEvents::from(values);
        let all = |events: &WorkerEvents| events.as_encoded().to_vec();
        let part = all(&first_try)[..300].to_vec();
        // The streams that arrived, what the worker returned in the end, and its
        // error. Only the rows of the stream that it returned are kept until the
        // result is refused.
        for (arrived, returned, error, is_kept) in [
            (vec![all(&first_try)], &first_try, None, true),
            (vec![part], &first_try, None, false),
            (
                vec![all(&failure)],
                &failure,
                Some("the worker ended early"),
                false,
            ),
            (vec![all(&conflict)], &conflict, None, true),
            (vec![all(&first_try)], &second_try, None, false),
            (
                vec![all(&first_try), all(&second_try)],
                &second_try,
                None,
                true,
            ),
        ] {
            let output = || WorkerOutput {
                error: error.map(str::to_owned),
                ..output_of(returned.clone())
            };
            let (mut complete, mut ingested) = after_an_earlier_result()?;
            let expected = ingest_unit_output(&mut complete, "scan", output(), &mut ingested, None)
                .map_err(|error| format!("{error:#}"));
            assert_eq!(
                expected.is_ok(),
                error.is_none() && *returned != conflict,
                "{expected:?}"
            );

            let (mut ahead, mut ingested) = after_an_earlier_result()?;
            let results = ResultsAhead::default();
            for stream in &arrived {
                let finished = FinishedEvents::of(ArrivingEvents::of(stream, 37));
                while results.ingest(&mut ahead, "scan", &finished) {}
            }
            assert!(ahead.has_rows_ahead());
            let events = results.take_of(&mut ahead, &output())?;
            assert_eq!(events.is_some(), is_kept);
            assert_eq!(ahead.has_rows_ahead(), is_kept);
            let result = ingest_unit_output(&mut ahead, "scan", output(), &mut ingested, events)
                .map_err(|error| format!("{error:#}"));
            assert_eq!(result, expected);
            assert!(!ahead.has_rows_ahead());
            assert_eq!(stored(&ahead)?, stored(&complete)?);
        }
        Ok(())
    }

    #[test]
    fn orphan_edge_in_a_failed_prefix_does_not_roll_back_independent_nodes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        store.start_scan("partial-scan", root.path(), false)?;
        let common = |event: &str, seq: u64| {
            json!({
                "event":event,"protocol_version":"1.0","scan_id":"partial-scan",
                "adapter":"go","adapter_version":"0.1.0","seq":seq
            })
        };
        let mut started = common("scan_started", 1);
        started["root"] = json!(root.path());
        started["project_code_executed"] = json!(false);
        started["safe_mode"] = json!(true);
        let mut profile = common("profile_declared", 2);
        profile["profile"] = json!({
            "id":"go:test","language":"go","features":[],"environment":{},"properties":{}
        });
        let mut node = common("node_upsert", 3);
        node["node"] = json!({
            "id":"file:kept","kind":"file","locator":"file://kept.go","properties":{}
        });
        let mut edge = common("edge_upsert", 4);
        edge["edge"] = json!({
            "id":"edge:orphan","site_id":"site:not-yet-emitted","source":"file:kept",
            "target":"file:missing","kind":"imports","phase":"source","environment":"host",
            "profile_id":"go:test","resolution_status":"resolved","precision":"exact",
            "condition":{"op":"all","conditions":[]},"generated":false,"evidence":[{
                "kind":"source","extractor":"fixture","extractor_version":"0.1.0",
                "path":"kept.go","start_line":1,"start_column":1,"end_line":1,"end_column":2,
                "properties":{}
            }]
        });
        let output = WorkerOutput {
            adapter: AdapterKind::Go,
            events: vec![started, profile, node, edge].into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: Some("malformed NDJSON after valid prefix".to_owned()),
            failure_kind: Some(WorkerFailureKind::MalformedProtocol),
            security_violation: false,
            peak_memory_bytes: None,
        };

        assert!(
            ingest_worker_output(
                &mut store,
                "partial-scan",
                output,
                Some(&mut BTreeMap::new()),
                None,
                None,
                None,
            )
            .is_err()
        );
        let snapshot = store.load_snapshot("partial-scan")?;
        assert!(snapshot.nodes.iter().any(|node| node.id == "file:kept"));
        assert!(snapshot.edges.is_empty());
        Ok(())
    }

    /// The core keeps graph events compact and ingests a stream pass by pass
    /// (#598). The Store must still receive every event type in ingest order,
    /// each type in stream order, without events of an unknown type.
    #[test]
    fn worker_output_is_ingested_in_event_type_order() -> Result<()> {
        let root = tempfile::tempdir()?;
        let common = |event: &str, seq: u64| {
            json!({
                "event":event,"protocol_version":"1.0","scan_id":"ordered-scan",
                "adapter":"go","adapter_version":"0.1.0","seq":seq
            })
        };
        let mut started = common("scan_started", 1);
        started["root"] = json!(root.path());
        started["project_code_executed"] = json!(false);
        started["safe_mode"] = json!(true);
        let mut profile = common("profile_declared", 2);
        profile["profile"] = json!({
            "id":"go:test","language":"go","features":[],"environment":{},"properties":{}
        });
        let node = |seq: u64, id: &str| {
            let mut node = common("node_upsert", seq);
            node["node"] = json!({
                "id":id,"kind":"file","locator":format!("file://{id}.go"),"properties":{}
            });
            node
        };
        let source = node(3, "file:source");
        let target = node(4, "file:target");
        let evidence = json!([{
            "kind":"source","extractor":"fixture","extractor_version":"0.1.0",
            "path":"source.go","start_line":1,"start_column":1,"end_line":1,"end_column":2,
            "properties":{}
        }]);
        let mut site = common("dependency_site", 5);
        site["site"] = json!({
            "id":"site:import","source":"file:source","kind":"import","specifier":"target",
            "profile_id":"go:test","resolution_status":"resolved","precision":"exact",
            "condition":{"op":"all","conditions":[]},"target_ids":["file:target"],
            "evidence":evidence
        });
        let mut edge = common("edge_upsert", 6);
        edge["edge"] = json!({
            "id":"edge:import","site_id":"site:import","source":"file:source",
            "target":"file:target","kind":"imports","phase":"source","environment":"host",
            "profile_id":"go:test","resolution_status":"resolved","precision":"exact",
            "condition":{"op":"all","conditions":[]},"generated":false,"evidence":evidence
        });
        let mut diagnostic = common("diagnostic", 7);
        diagnostic["diagnostic"] = json!({
            "id":"diagnostic:fixture","severity":"info","code":"fixture",
            "message":"fixture diagnostic"
        });
        let mut file = common("file_completed", 8);
        file["path"] = json!("source.go");
        file["discovered_sites"] = json!(1);
        file["emitted_sites"] = json!(1);
        file["skipped_sites"] = json!(0);
        file["skipped"] = json!(false);
        let unknown = common("unknown_event", 9);

        // Edges and nodes before the sites and nodes they reference only
        // ingest when the stream is reordered by event type.
        let stream = vec![
            edge.clone(),
            unknown,
            file.clone(),
            target.clone(),
            diagnostic.clone(),
            site.clone(),
            profile.clone(),
            source.clone(),
            started.clone(),
        ];
        let mut reordered = Store::open_in_memory()?;
        reordered.start_scan("ordered-scan", root.path(), false)?;
        let mut global_upserts = BTreeMap::new();
        ingest_worker_output(
            &mut reordered,
            "ordered-scan",
            WorkerOutput {
                adapter: AdapterKind::Go,
                events: stream.into(),
                stderr: String::new(),
                stderr_truncated: false,
                error: None,
                failure_kind: None,
                security_violation: false,
                peak_memory_bytes: None,
            },
            Some(&mut global_upserts),
            None,
            None,
            None,
        )?;
        assert_eq!(
            global_upserts.keys().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                ("diagnostic".to_owned(), "diagnostic:fixture".to_owned()),
                ("edge".to_owned(), "edge:import".to_owned()),
                ("node".to_owned(), "file:source".to_owned()),
                ("node".to_owned(), "file:target".to_owned()),
                ("profile".to_owned(), "go:test".to_owned()),
                ("site".to_owned(), "site:import".to_owned()),
            ])
        );

        let mut expected = Store::open_in_memory()?;
        expected.start_scan("ordered-scan", root.path(), false)?;
        expected.ingest_events(&[
            &started,
            &profile,
            &target,
            &source,
            &site,
            &edge,
            &diagnostic,
            &file,
        ])?;
        let snapshot = reordered.load_snapshot("ordered-scan")?;
        let expected = expected.load_snapshot("ordered-scan")?;
        assert_eq!(snapshot.profiles, expected.profiles);
        assert_eq!(snapshot.nodes, expected.nodes);
        assert_eq!(snapshot.sites, expected.sites);
        assert_eq!(snapshot.edges, expected.edges);
        assert_eq!(snapshot.evidence, expected.evidence);
        assert_eq!(snapshot.diagnostics, expected.diagnostics);
        assert_eq!(snapshot.file_coverage, expected.file_coverage);
        assert_eq!(snapshot.coverage, expected.coverage);
        assert_eq!(snapshot.edges.len(), 1);
        assert_eq!(snapshot.nodes.len(), 2);
        Ok(())
    }

    #[test]
    fn failed_analysis_unit_store_transaction_does_not_leak_in_memory_deltas() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        store.start_scan("atomic-scan", root.path(), false)?;
        let common = |event: &str, seq: u64| {
            json!({
                "event":event,"protocol_version":"1.0","scan_id":"atomic-scan",
                "adapter":"go","adapter_version":"0.1.0","seq":seq
            })
        };
        let mut profile = common("profile_declared", 1);
        profile["profile"] = json!({
            "id":"go:atomic",
            "language":"go",
            "features":[],
            "environment":{},
            "properties":{
                "analysis_unit_contract": ANALYSIS_UNIT_WORKER_CONTRACT_VERSION,
                "analysis_unit_id":"atomic-unit",
                "analysis_stage":"syntax"
            }
        });
        let mut node = common("node_upsert", 2);
        node["node"] = json!({
            "id":"file:atomic",
            "kind":"file",
            "locator":"file://atomic.go",
            "properties":{}
        });
        let mut invalid_edge = common("edge_upsert", 3);
        invalid_edge["edge"] = json!({
            "id":"edge:atomic-orphan",
            "site_id":"site:missing",
            "source":"file:atomic",
            "target":"file:missing",
            "kind":"imports",
            "phase":"source",
            "environment":"host",
            "profile_id":"go:atomic",
            "resolution_status":"resolved",
            "precision":"exact",
            "condition":{"op":"all","conditions":[]},
            "generated":false,
            "evidence":[]
        });
        let mut file = common("file_completed", 4);
        file["path"] = json!("atomic.go");
        file["discovered_sites"] = json!(1);
        file["emitted_sites"] = json!(1);
        file["skipped_sites"] = json!(0);
        file["skipped"] = json!(false);
        let mut profile_completed = common("profile_completed", 5);
        profile_completed["profile_id"] = json!("go:atomic");
        profile_completed["coverage"] = json!({
            "profiles":1,"files_discovered":1,"files_analyzed":1,"files_skipped":0,
            "dependency_sites":0,"resolved":0,"candidates":0,"external":0,
            "unresolved":0,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        });
        let mut scan_completed = common("scan_completed", 6);
        scan_completed["coverage"] = profile_completed["coverage"].clone();

        let output = WorkerOutput {
            adapter: AdapterKind::Go,
            events: vec![
                profile,
                node,
                invalid_edge,
                file,
                profile_completed,
                scan_completed,
            ]
            .into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        let mut global_upserts = BTreeMap::new();
        let mut file_ledgers = BTreeMap::new();
        let mut unit_file_paths = AnalysisUnitFilePaths::new();
        let mut pending = PendingAnalysisUnitCompletions::new();
        assert!(
            ingest_worker_output(
                &mut store,
                "atomic-scan",
                output,
                Some(&mut global_upserts),
                Some(&mut file_ledgers),
                Some(&mut unit_file_paths),
                Some(&mut pending),
            )
            .is_err()
        );
        assert!(global_upserts.is_empty());
        assert!(file_ledgers.is_empty());
        assert!(unit_file_paths.is_empty());
        assert!(pending.is_empty());
        assert!(store.load_snapshot("atomic-scan")?.nodes.is_empty());
        assert!(store.load_snapshot("atomic-scan")?.file_coverage.is_empty());
        Ok(())
    }

    #[test]
    fn analysis_unit_file_ledgers_merge_by_path_and_keep_legacy_coverage() -> Result<()> {
        let unit_events = |stage: &str, discovered: u64, emitted: u64, skipped: u64| {
            vec![
                json!({
                    "event": "profile_declared",
                    "profile": {"properties": {
                        "analysis_unit_contract": ANALYSIS_UNIT_WORKER_CONTRACT_VERSION,
                        "analysis_stage": stage,
                    }}
                }),
                json!({
                    "event": "file_completed",
                    "path": "main.go",
                    "discovered_sites": discovered,
                    "emitted_sites": emitted,
                    "skipped_sites": skipped,
                    "skipped": skipped > 0,
                }),
                json!({
                    "event": "scan_completed",
                    "coverage": {
                        "files_discovered": 1,
                        "files_analyzed": if skipped == 0 { 1 } else { 0 },
                        "files_skipped": if skipped > 0 { 1 } else { 0 },
                    }
                }),
            ]
        };

        let mut ledgers = BTreeMap::new();
        let mut syntax = unit_events("syntax", 2, 2, 0);
        merge_file_coverage_events(&mut syntax, AdapterKind::Go, &mut ledgers)?;
        assert_eq!(syntax[2]["coverage"]["files_discovered"], 1);
        assert_eq!(syntax[2]["coverage"]["files_analyzed"], 0);

        let mut semantic = unit_events("semantic", 3, 3, 0);
        merge_file_coverage_events(&mut semantic, AdapterKind::Go, &mut ledgers)?;
        assert_eq!(semantic[2]["coverage"]["files_discovered"], 0);
        assert_eq!(semantic[2]["coverage"]["files_analyzed"], 1);
        assert_eq!(semantic[1]["discovered_sites"], 5);
        assert_eq!(semantic[1]["emitted_sites"], 5);

        let mut legacy = vec![
            json!({
                "event": "profile_declared",
                "profile": {"properties": {}}
            }),
            json!({
                "event": "file_completed",
                "path": "main.go",
                "discovered_sites": 2,
                "emitted_sites": 1,
                "skipped_sites": 1,
                "skipped": true,
                "reason": "legacy",
            }),
            json!({
                "event": "scan_completed",
                "coverage": {"files_discovered": 4, "files_analyzed": 2, "files_skipped": 2}
            }),
        ];
        let before = legacy.clone();
        merge_file_coverage_events(&mut legacy, AdapterKind::Go, &mut ledgers)?;
        assert_eq!(legacy, before);
        Ok(())
    }

    #[test]
    fn analysis_unit_stage_join_adds_semantic_completeness_only_after_both_stages() -> Result<()> {
        let root = tempfile::tempdir()?;
        let common = |event: &str, scan_id: &str, seq: u64| {
            json!({
                "event": event,
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "go",
                "adapter_version": "0.5.4",
                "seq": seq,
            })
        };
        let completion = |scan_id: &str, profile_id: &str, event: &str, completeness: Value| {
            let mut value = common(
                event,
                scan_id,
                if event == "profile_completed" { 1 } else { 2 },
            );
            if event == "profile_completed" {
                value["profile_id"] = json!(profile_id);
            }
            let reasons = if profile_id == "profile:syntax" {
                json!(["go-packages-parser-fallback"])
            } else {
                json!([])
            };
            value["coverage"] = json!({
                "profiles": 1,
                "files_discovered": 9,
                "files_analyzed": 9,
                "files_skipped": 0,
                "dependency_sites": 0,
                "resolved": 0,
                "candidates": 0,
                "external": 0,
                "unresolved": 0,
                "unsupported_syntax": 0,
                "project_code_executed": false,
                "completeness": completeness,
                "reasons": reasons,
            });
            value
        };

        let mut store = Store::open_in_memory()?;
        store.start_scan("joined", root.path(), false)?;
        let profile_declared = |scan_id: &str, id: &str, stage: &str, seq: u64| {
            let mut value = common("profile_declared", scan_id, seq);
            value["profile"] = json!({
                "id": id,
                "language": "go",
                "features": [],
                "environment": {},
                "properties": {
                    "analysis_unit_contract": ANALYSIS_UNIT_WORKER_CONTRACT_VERSION,
                    "analysis_unit_id": "unit",
                    "analysis_stage": stage,
                },
            });
            value
        };
        let joined_syntax_profile = profile_declared("joined", "profile:syntax", "syntax", 1);
        let joined_semantic_profile = profile_declared("joined", "profile:semantic", "semantic", 2);
        store.ingest_events(&[&joined_syntax_profile, &joined_semantic_profile])?;
        let mut file = common("file_completed", "joined", 3);
        file["path"] = json!("main.go");
        file["discovered_sites"] = json!(0);
        file["emitted_sites"] = json!(0);
        file["skipped_sites"] = json!(0);
        file["skipped"] = json!(false);
        store.ingest_event(&file)?;
        let mut pending = PendingAnalysisUnitCompletions::new();
        pending.insert(
            (AdapterKind::Go, "unit".to_owned(), "syntax".to_owned()),
            vec![
                completion(
                    "joined",
                    "profile:syntax",
                    "profile_completed",
                    json!(["syntax-complete"]),
                ),
                completion(
                    "joined",
                    "profile:syntax",
                    "scan_completed",
                    json!(["syntax-complete"]),
                ),
            ],
        );
        pending.insert(
            (AdapterKind::Go, "unit".to_owned(), "semantic".to_owned()),
            vec![
                completion(
                    "joined",
                    "profile:semantic",
                    "profile_completed",
                    json!(["syntax-complete", "semantic-complete"]),
                ),
                completion(
                    "joined",
                    "profile:semantic",
                    "scan_completed",
                    json!(["syntax-complete", "semantic-complete"]),
                ),
            ],
        );
        let mut unit_file_paths = AnalysisUnitFilePaths::new();
        unit_file_paths
            .entry((AdapterKind::Go, "unit".to_owned()))
            .or_default()
            .insert("main.go".to_owned());
        let mut ledgers = BTreeMap::new();
        ledgers.insert(
            ("go".to_owned(), "main.go".to_owned()),
            FileCoverageLedger {
                discovered_sites: 0,
                emitted_sites: 0,
                skipped_sites: 0,
                skipped: false,
                reason: None,
            },
        );
        assert_eq!(
            unit_file_counts(AdapterKind::Go, "unit", &unit_file_paths, &ledgers),
            (1, 1, 0)
        );
        finalize_analysis_unit_completions(
            &mut store,
            &mut pending,
            &unit_file_paths,
            &ledgers,
            true,
        )?;
        let snapshot = store.load_snapshot("joined")?;
        assert_eq!(snapshot.coverage.files_discovered, 1);
        assert_eq!(snapshot.coverage.files_analyzed, 1);
        assert!(
            snapshot
                .coverage
                .completeness
                .iter()
                .any(|level| level == "semantic-complete")
        );
        let syntax_profile = snapshot
            .profiles
            .iter()
            .find(|profile| profile.id == "profile:syntax")
            .and_then(|profile| profile.coverage.as_ref())
            .context("joined syntax profile coverage was not stored")?;
        assert!(
            !syntax_profile
                .completeness
                .iter()
                .any(|level| level == "semantic-complete")
        );
        assert!(
            syntax_profile
                .reasons
                .iter()
                .any(|reason| reason == "go-packages-parser-fallback")
        );
        assert!(
            !snapshot
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "go-packages-parser-fallback")
        );

        let mut failed_store = Store::open_in_memory()?;
        failed_store.start_scan("failed", root.path(), false)?;
        let mut failed_file = common("file_completed", "failed", 3);
        failed_file["path"] = json!("main.go");
        failed_file["discovered_sites"] = json!(0);
        failed_file["emitted_sites"] = json!(0);
        failed_file["skipped_sites"] = json!(0);
        failed_file["skipped"] = json!(false);
        failed_store.ingest_event(&failed_file)?;
        let mut failed_pending = PendingAnalysisUnitCompletions::new();
        failed_pending.insert(
            (AdapterKind::Go, "unit".to_owned(), "syntax".to_owned()),
            vec![
                completion(
                    "failed",
                    "profile:syntax",
                    "profile_completed",
                    json!(["syntax-complete"]),
                ),
                completion(
                    "failed",
                    "profile:syntax",
                    "scan_completed",
                    json!(["syntax-complete"]),
                ),
            ],
        );
        failed_pending.insert(
            (AdapterKind::Go, "unit".to_owned(), "semantic".to_owned()),
            vec![
                completion(
                    "failed",
                    "profile:semantic",
                    "profile_completed",
                    json!(["syntax-complete", "semantic-complete"]),
                ),
                completion(
                    "failed",
                    "profile:semantic",
                    "scan_completed",
                    json!(["syntax-complete", "semantic-complete"]),
                ),
            ],
        );
        finalize_analysis_unit_completions(
            &mut failed_store,
            &mut failed_pending,
            &unit_file_paths,
            &ledgers,
            false,
        )?;
        let failed_snapshot = failed_store.load_snapshot("failed")?;
        assert!(
            !failed_snapshot
                .coverage
                .completeness
                .iter()
                .any(|level| level == "semantic-complete")
        );
        Ok(())
    }

    #[test]
    fn worker_profiles_are_bound_to_one_validated_selection_plan() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("main.go"), "package main\n")?;
        let plan = plan_repository_profiles(root.path(), &Config::default(), None)?.plan;
        let output = WorkerOutput {
            adapter: AdapterKind::Go,
            events: vec![json!({
                "event":"profile_declared",
                "profile":{
                    "id":"go:test",
                    "language":"go",
                    "features":[],
                    "environment":{},
                    "properties":{}
                }
            })]
            .into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        let bound = bind_worker_output_to_profile_plan(output, &plan)
            .map_err(|rejection| rejection.error)?;
        let bound_events = bound.events.to_values();
        let properties = &bound_events[0]["profile"]["properties"];
        assert_eq!(properties["profile_selection_plan_id"], plan.plan_id);
        assert_eq!(
            properties["profile_selection_input_digest"],
            plan.input_digest
        );
        assert_eq!(properties["profile_selection_mode"], "automatic");
        assert_eq!(
            properties["profile_selection_complete"],
            plan.summary.selection_complete
        );
        assert_eq!(
            properties["profile_selection_selected_profile_ids"],
            serde_json::to_value(
                plan.selected
                    .iter()
                    .map(|entry| &entry.profile_id)
                    .collect::<Vec<_>>()
            )?
        );

        let null_properties = WorkerOutput {
            adapter: AdapterKind::Go,
            events: vec![json!({
                "event":"profile_declared",
                "profile":{
                    "id":"go:test",
                    "language":"go",
                    "features":[],
                    "environment":{},
                    "properties":null
                }
            })]
            .into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        let bound = bind_worker_output_to_profile_plan(null_properties, &plan)
            .map_err(|rejection| rejection.error)?;
        assert_eq!(
            bound.events.to_values()[0]["profile"]["properties"]["profile_selection_plan_id"],
            plan.plan_id
        );

        let collision = WorkerOutput {
            adapter: AdapterKind::Go,
            events: vec![json!({
                "event":"profile_declared",
                "profile":{
                    "id":"go:test",
                    "language":"go",
                    "features":[],
                    "environment":{},
                    "properties":{"profile_selection_plan_id":"forged"}
                }
            })]
            .into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        let mut failures = Vec::new();
        assert!(
            bind_worker_outputs_to_profile_plan(vec![collision], &plan, &mut failures).is_empty()
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, WorkerFailureKind::MalformedProtocol);
        assert!(
            failures[0]
                .detail
                .contains("reserved profile-selection metadata")
        );
        Ok(())
    }

    #[test]
    fn canonical_sha256_value_matches_canonical_json_across_shapes() {
        let cases = vec![
            json!(null),
            json!(true),
            json!(false),
            json!(0),
            json!(-42),
            json!(3.5),
            json!("plain \"escaped\" \\ \n \t 日本語"),
            json!([]),
            json!([1, "two", {"b": 2, "a": 1}, null]),
            json!({
                "z": [true, {"nested_z": "x", "nested_a": [3, 2, 1]}],
                "a": {"\"quote\"": 1, "α": 2, "A": 3},
                "m": {}
            }),
        ];
        assert_eq!(cases.len(), 10);
        for case in &cases {
            let expected: [u8; 32] =
                Sha256::digest(depgraph_protocol::canonical_json(case).as_bytes()).into();
            assert_eq!(canonical_sha256_value(case), expected);
        }
    }

    #[test]
    fn ingest_worker_output_rolls_back_atomically_on_mid_stream_cross_worker_conflict() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let mut store = Store::open_in_memory()?;
        let scan_id = "atomic-conflict-scan";
        store.start_scan(scan_id, root.path(), false)?;

        let common = |event: &str, seq: u64| {
            json!({
                "event": event,
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": seq
            })
        };
        let node_event = |seq: u64, id: &str, name: &str| {
            let mut event = common("node_upsert", seq);
            event["node"] = json!({
                "id": id,
                "kind": "file",
                "locator": format!("file://src/{id}.ts"),
                "display_name": name,
                "properties": {"path": format!("src/{id}.ts")}
            });
            event
        };
        let mut global_upserts = BTreeMap::new();
        let first = WorkerOutput {
            adapter: AdapterKind::Web,
            events: vec![node_event(1, "shared", "first.ts")].into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        ingest_worker_output(
            &mut store,
            scan_id,
            first,
            Some(&mut global_upserts),
            None,
            None,
            None,
        )?;
        assert_eq!(global_upserts.len(), 1);
        assert!(store.load_scan_node_payload(scan_id, "shared")?.is_some());

        // Second stream has one clean new node followed by a conflicting upsert
        // for `shared`. The Store transaction and `global_upserts` must both
        // roll back so `uncommitted` never leaks into either.
        let second = WorkerOutput {
            adapter: AdapterKind::Web,
            events: vec![
                node_event(1, "uncommitted", "new.ts"),
                node_event(2, "shared", "conflicting.ts"),
            ]
            .into(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        };
        let err = ingest_worker_output(
            &mut store,
            scan_id,
            second,
            Some(&mut global_upserts),
            None,
            None,
            None,
        )
        .expect_err("conflicting mid-stream upsert must fail");
        assert!(
            err.to_string()
                .contains("conflicting cross-worker node upsert for shared")
        );
        assert_eq!(global_upserts.len(), 1);
        assert!(!global_upserts.contains_key(&("node".to_owned(), "uncommitted".to_owned())));
        assert!(
            store
                .load_scan_node_payload(scan_id, "uncommitted")?
                .is_none()
        );
        Ok(())
    }
}
