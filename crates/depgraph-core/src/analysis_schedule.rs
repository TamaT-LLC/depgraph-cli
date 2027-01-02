//! Bind static discovery to an explicitly negotiated worker capability.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsString,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    analysis_checkpoint::{UnitCheckpointKey, UnitCheckpointStore},
    analysis_execution::{
        AnalysisExecutionContext, AnalysisInputValidation, AnalysisWorkItem, ReadWitness,
    },
    analysis_plan::{
        AnalysisAdapter, AnalysisPlan, AnalysisUnit, AnalysisUnitKind, path_belongs_to_adapter,
        plan_analysis_units, plan_analysis_units_with_preflight, source_path_belongs_to_adapter,
    },
    analysis_split::{
        AnalysisAdapterBoundary, AnalysisExecutionUnit, AnalysisSplitBudget, AnalysisSplitInput,
        AnalysisSplitPlan, AnalysisStage, measure_source_sizes, plan_analysis_split,
    },
    cache::{
        PreflightInventorySnapshot, ScanCachePreparation, ToolOutputCheck,
        fingerprint_adapters_with, fingerprint_scan_inputs, fingerprint_toolchains_with,
        prepare_scan_cache_with, verify_inputs_against_preflight_witness,
    },
    go_dependency_witness::{
        GoDependencyWitness, compute_go_dependency_witness, compute_go_module_witness,
    },
    go_module_cache::GoModuleCache,
    repository_inventory::build_repository_file_inventory,
    rust_unit_inputs::{current_rust_input_digest, is_rust_input_digest},
    scan::ScanCacheMode,
    worker::{
        AdapterKind, WorkerSpec, probe_worker_version_with_cancellation_and_memo,
        worker_capabilities,
    },
};

pub(crate) struct AnalysisSchedule {
    pub plan: Option<AnalysisPlan>,
    pub plan_matches_preflight_inventory: bool,
    /// The pre-split decision for every source-batch adapter: ownership and
    /// loader scopes, estimates, split reasons, and the parallelism decision.
    /// `None` when no worker negotiated source batches.
    pub split_plan: Option<AnalysisSplitPlan>,
    pub work: Vec<AnalysisWorkItem>,
    /// The split-plan execution unit each work item runs, by work index.
    /// Items of adapters without a split plan have no execution unit.
    pub execution_unit_ids: Vec<Option<String>>,
    pub input_proof: Option<Arc<AnalysisInputProof>>,
    /// What a re-split needs to derive replacement work items for the same
    /// discovery plan; `None` when no worker negotiated source batches.
    pub resplit: Option<AnalysisResplitContext>,
}

/// Work for one adapter, kept in worker order until the shared split plan
/// has been decided for every source-batch adapter.
enum ScheduledAdapter<'a> {
    Ready(Vec<AnalysisWorkItem>),
    SourceBatches(Box<SourceBatchSchedule<'a>>),
}

struct SourceBatchSchedule<'a> {
    adapter: AdapterKind,
    spec: WorkerSpec,
    units: Vec<&'a AnalysisUnit>,
    capabilities: Vec<String>,
    batch_contexts: Vec<SourceBatchContext>,
    execution_digest: Option<String>,
}

/// The scheduling inputs a re-split reproduces: the split input that rebuilt
/// the current plan and, per source-batch adapter, the worker, unit contexts,
/// and execution digest the original work items were derived from.
pub(crate) struct AnalysisResplitContext {
    pub split_input: AnalysisSplitInput,
    adapters: Vec<ResplitAdapter>,
    refinement_cache: Option<(UnitCheckpointStore, String)>,
}

struct ResplitAdapter {
    adapter: AdapterKind,
    spec: WorkerSpec,
    unit_ids: Vec<String>,
    batch_contexts: Vec<SourceBatchContext>,
    execution_digest: Option<String>,
}

impl AnalysisResplitContext {
    pub(crate) fn remember_refinements(&self, plan: &AnalysisSplitPlan) {
        if let Some((cache, key)) = &self.refinement_cache
            && let Err(error) = cache.write_refinements(key, &plan.refinements)
        {
            tracing::warn!(%error, "analysis refinements could not be cached");
        }
    }

    /// Work items for the execution units in `only`, in the order the refined
    /// split plan and the worker stages define, built exactly like the
    /// original schedule so their chunk identity and checkpoint keys agree.
    pub(crate) fn work_items(
        &self,
        context: &AnalysisExecutionContext<'_>,
        plan: &AnalysisPlan,
        split_plan: &AnalysisSplitPlan,
        only: &BTreeSet<String>,
    ) -> Vec<(String, AnalysisWorkItem)> {
        let mut work = Vec::new();
        for adapter in &self.adapters {
            let units = adapter
                .unit_ids
                .iter()
                .filter_map(|id| plan.unit(id))
                .collect::<Vec<_>>();
            if units.len() != adapter.unit_ids.len() {
                continue;
            }
            work.extend(
                source_batch_work_items(
                    context,
                    split_plan,
                    adapter.adapter,
                    &adapter.spec,
                    &units,
                    &adapter.batch_contexts,
                    adapter.execution_digest.as_deref(),
                )
                .into_iter()
                .filter(|(execution_unit_id, _)| only.contains(execution_unit_id)),
            );
        }
        work
    }
}

/// Digest of what a request reports for units other than its own: metadata it
/// owns from outside its unit's root, and the configs of every other unit that
/// reads an owned TypeScript config. Whether an option of a shared config is
/// used at all, and so whether it is a problem, depends on those readers.
fn shared_metadata_digest(
    unit: &AnalysisUnit,
    units: &[&AnalysisUnit],
    request: &serde_json::Value,
) -> Option<String> {
    let mut shared = Vec::new();
    for path in request["auxiliary_paths"]
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
    {
        let is_config = crate::analysis_plan::is_typescript_config(path);
        let readers: Vec<_> = units
            .iter()
            .filter(|reader| {
                is_config
                    && reader.id != unit.id
                    && reader
                        .config_paths
                        .binary_search_by(|config| config.as_str().cmp(path))
                        .is_ok()
            })
            .map(|reader| (&reader.id, &reader.config_fingerprint))
            .collect();
        if !readers.is_empty() || !crate::analysis_plan::is_within(path, &unit.unit_root) {
            shared.push((path, readers));
        }
    }
    (!shared.is_empty()).then(|| format!("{:x}", Sha256::digest(json!(shared).to_string())))
}

/// The part of a key that holds the external Go modules a unit is loaded with.
const GO_MODULES_PART: &str = "go-modules";

fn bind_go_modules(context_fingerprint: &str, modules: Option<&str>) -> String {
    bind_part("analysis-go-modules-v1", context_fingerprint, modules)
}

fn bind_shared_metadata(input_digest: &str, shared_digest: Option<&str>) -> String {
    bind_part("analysis-shared-metadata-v1", input_digest, shared_digest)
}

/// An input digest that holds one more part, or the same one without the part.
fn bind_part(contract: &str, input_digest: &str, part: Option<&str>) -> String {
    part.map_or_else(
        || input_digest.to_owned(),
        |part| {
            let payload = format!("{contract}\0{input_digest}\0{part}");
            format!("{:x}", Sha256::digest(payload))
        },
    )
}

/// Every work item of one source-batch adapter under `split_plan`, with the
/// split-plan execution unit it runs.
fn source_batch_work_items(
    context: &AnalysisExecutionContext<'_>,
    split_plan: &AnalysisSplitPlan,
    adapter: AdapterKind,
    spec: &WorkerSpec,
    units: &[&AnalysisUnit],
    batch_contexts: &[SourceBatchContext],
    execution_digest: Option<&str>,
) -> Vec<(String, AnalysisWorkItem)> {
    let boundary = split_plan
        .boundaries
        .iter()
        .find(|boundary| boundary.adapter == analysis_adapter(adapter))
        .expect("source batches require an adapter boundary");
    // The boundary selected from the worker's capabilities already records
    // whether it negotiated loader scope; the binding and the byte-bounded
    // partition follow the same decision.
    let loader_scope = boundary.loader_scope;
    let mut work = Vec::new();
    for stage in boundary.stages() {
        for (unit, batch_context) in units.iter().zip(batch_contexts) {
            let requests = source_batch_requests_for_stage(
                split_plan,
                unit,
                stage,
                batch_context,
                loader_scope,
            );
            for (execution_unit_id, mut request) in requests {
                let shared_digest = shared_metadata_digest(unit, units, &request);
                let unit_id = format!(
                    "{}:{}:{}",
                    unit.id,
                    stage.as_str(),
                    request["chunk_id"].as_str().unwrap_or_default()
                );
                // Parsing reads no external module.
                let go_modules = batch_context
                    .go_modules
                    .as_deref()
                    .filter(|_| stage != AnalysisStage::Syntax);
                let input_digest =
                    if stage == AnalysisStage::Syntax || batch_context.semantic_reusable {
                        request["context_fingerprint"]
                            .as_str()
                            .map(|context| bind_go_modules(context, go_modules))
                    } else {
                        None
                    };
                // A Web key holds the witness-neutral context; the executor
                // binds the declarations and lockfile facts the worker read.
                let read_witness = (context.cache_mode == ScanCacheMode::Enabled
                    && input_digest.is_some())
                .then_some(batch_context.read_witness.as_ref())
                .flatten();
                let checkpoint_key = if context.cache_mode == ScanCacheMode::Enabled {
                    input_digest
                        .zip(execution_digest)
                        .map(|(input, execution)| UnitCheckpointKey {
                            unit_id: unit_id.clone(),
                            input_digest: bind_shared_metadata(
                                read_witness.map_or(&input, |witness| &witness.neutral_context),
                                shared_digest.as_deref(),
                            ),
                            execution_digest: execution.to_owned(),
                            root_digest: root_digest(context.root),
                            reference_digest: None,
                            lockfile_digest: read_witness
                                .map(|witness| witness.lockfile_bytes.clone()),
                            declaration_digest: None,
                        })
                } else {
                    None
                };
                // A worker that reports its reads keeps them within the line
                // and output limits this scan enforces.
                if read_witness.is_some_and(|witness| witness.lockfile_reads)
                    && let Some(request) = request.as_object_mut()
                {
                    request.insert(
                        "witness_line_bytes".to_owned(),
                        context.config.scan.max_protocol_line_bytes.into(),
                    );
                    request.insert(
                        "witness_stream_bytes".to_owned(),
                        context.config.scan.max_protocol_bytes.into(),
                    );
                }
                let read_witness = read_witness.map(|witness| ReadWitness {
                    lockfile_bytes_digest: witness.lockfile_bytes.clone(),
                    declarations_digest: witness.declarations.clone(),
                    lockfile_reads: witness.lockfile_reads && stage == AnalysisStage::Semantic,
                });
                let mut key_parts = unit.checkpoint_parts.0.clone();
                key_parts
                    .extend(shared_digest.map(|digest| ("shared-metadata".to_owned(), digest)));
                key_parts.extend(
                    go_modules.map(|modules| (GO_MODULES_PART.to_owned(), modules.to_owned())),
                );
                work.push((
                    execution_unit_id,
                    AnalysisWorkItem {
                        read_witness,
                        key_parts,
                        unit_id,
                        request: Some(request),
                        checkpoint_key,
                        spec: spec.clone(),
                    },
                ));
            }
        }
    }
    work
}

/// A repository-wide content witness shared by all analysis units.  The
/// initial digest may come from the bounded cache fingerprint, while
/// revalidation always uses the streamed proof so cache-size limits cannot
/// disable ordinary scans.  The first pre-reuse validation is memoized for
/// the whole schedule; the postflight check deliberately recomputes it.
pub(crate) struct AnalysisInputProof {
    expected_content_digest: String,
    preflight_witness: Option<PreflightInventorySnapshot>,
    preflight_reuse_valid: OnceLock<bool>,
    /// The external modules the keys of Go units were derived from.
    module_cache: OnceLock<GoModuleCache>,
}

impl AnalysisInputProof {
    #[cfg(test)]
    fn new(expected_content_digest: String) -> Self {
        Self::from_parts(expected_content_digest, None)
    }

    fn from_parts(
        expected_content_digest: String,
        preflight_witness: Option<PreflightInventorySnapshot>,
    ) -> Self {
        Self {
            expected_content_digest,
            preflight_witness,
            preflight_reuse_valid: OnceLock::new(),
            module_cache: OnceLock::new(),
        }
    }

    pub(crate) fn expected_content_digest(&self) -> &str {
        &self.expected_content_digest
    }

    fn matches(
        &self,
        root: &Path,
        store_path: Option<&Path>,
        validation: AnalysisInputValidation,
    ) -> bool {
        match validation {
            AnalysisInputValidation::Reuse => self.matches_before_reuse(root, store_path),
            AnalysisInputValidation::CheckpointWrite => {
                self.matches_checkpoint_write(root, store_path)
            }
        }
    }

    /// Validate the repository content once before any checkpoint can be
    /// reused. All units share the result to avoid hashing the repository once
    /// per queued item.
    pub(crate) fn matches_before_reuse(&self, root: &Path, store_path: Option<&Path>) -> bool {
        *self
            .preflight_reuse_valid
            .get_or_init(|| self.matches_checkpoint_write(root, store_path))
    }

    /// Recompute the witness at the publication boundary. This is separate
    /// from the memoized pre-reuse check because files may change while units
    /// are running.
    pub(crate) fn matches_postflight(&self, root: &Path, store_path: Option<&Path>) -> bool {
        fingerprint_scan_inputs(root, store_path)
            .is_ok_and(|digest| digest == self.expected_content_digest)
    }

    /// Whether the external modules still are what the key of a Go unit says.
    /// The repository's content can't tell: the module cache is outside of it.
    fn matches_go_modules(&self, modules: &str, validation: AnalysisInputValidation) -> bool {
        self.module_cache
            .get()
            .is_some_and(|module_cache| match validation {
                AnalysisInputValidation::Reuse => module_cache.held_lately(modules),
                AnalysisInputValidation::CheckpointWrite => module_cache.still_holds(modules),
            })
    }

    /// Whether the external modules still are what the results that were used
    /// again were made from. Checked before the scan is published.
    pub(crate) fn reused_go_modules_still_match(&self) -> bool {
        self.module_cache
            .get()
            .is_none_or(GoModuleCache::reused_still_hold)
    }

    /// Validate a newly produced checkpoint against a fresh repository
    /// witness. This must not use the pre-reuse memo because a worker can
    /// observe a different input set after that memo was populated.
    pub(crate) fn matches_checkpoint_write(&self, root: &Path, store_path: Option<&Path>) -> bool {
        if let Some(witness) = self.preflight_witness.as_ref() {
            verify_inputs_against_preflight_witness(root, store_path, witness)
        } else {
            self.matches_postflight(root, store_path)
        }
    }
}

const GO_SYNTAX_CHECKPOINT_CONTRACT_VERSION: &str = "depgraph-analysis-unit-syntax-checkpoint-v1";
pub(crate) const SOURCE_BATCH_CONTRACT: &str = "depgraph-analysis-unit-v2";

fn go_syntax_checkpoint_input_digest(content_digest: &str, unit_digest: &str) -> String {
    depgraph_protocol::stable_id_from_value(
        "analysis-unit-syntax-checkpoint",
        &json!({
            "contract_version": GO_SYNTAX_CHECKPOINT_CONTRACT_VERSION,
            "repository_content": content_digest,
            "unit_ownership": unit_digest,
        }),
    )
}

/// Bind discovered units to worker capabilities and verified checkpoint inputs.
/// Reuse admission probes while retaining execution and input fingerprint checks.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_analysis_schedule(
    context: &AnalysisExecutionContext<'_>,
    workers: Vec<(AdapterKind, WorkerSpec)>,
    store_path: Option<&Path>,
    profile_plan_id: &str,
    initial_content_digest: Option<String>,
    preflight_inventory: Option<PreflightInventorySnapshot>,
    probed_capabilities: &BTreeMap<AdapterKind, Vec<String>>,
) -> Result<AnalysisSchedule> {
    let plan = match plan_analysis_units_with_preflight(
        context.root,
        context.config,
        store_path,
        preflight_inventory.as_ref(),
    ) {
        Ok(plan) => Some(plan),
        Err(error) => {
            // Discovery is an optimization boundary. Existing adapters still
            // diagnose malformed manifests using their established contracts.
            tracing::warn!(%error, "analysis discovery unavailable; using repository worker scope");
            None
        }
    };
    let plan_matches_preflight_inventory = plan.is_some() && preflight_inventory.is_some();
    let mut input_proof = None;
    let mut batch_inventory = None;
    let mut batch_file_cache: Option<BatchFileDigestCache> = None;
    let mut scheduled = Vec::new();
    for (adapter, spec) in workers {
        let mut work = Vec::new();
        let units = plan
            .as_ref()
            .map(|plan| {
                plan.executable_units()
                    .into_iter()
                    .filter(|unit| unit.adapter.as_str() == adapter.name())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let capabilities =
            if matches!(adapter, AdapterKind::Go | AdapterKind::Web) && !units.is_empty() {
                // The whole-snapshot cache admission may already have made
                // this exact handshake. Input and execution fingerprints are
                // still checked before reuse, checkpoint writes and promotion.
                if let Some(capabilities) = probed_capabilities.get(&adapter) {
                    capabilities.clone()
                } else {
                    probe_worker_version_with_cancellation_and_memo(
                        &spec,
                        context.root,
                        context.cancellation,
                        Some(context.tool_fingerprints),
                    )
                    .await
                    .ok()
                    .map(|version| worker_capabilities(&version))
                    .unwrap_or_default()
                }
            } else {
                Vec::new()
            };
        let supports_batches = capabilities
            .iter()
            .any(|capability| capability == "analysis-source-batch-v1");
        let capability_supports_units = matches!(adapter, AdapterKind::Go | AdapterKind::Web)
            && !units.is_empty()
            && (adapter != AdapterKind::Go
                || plan.as_ref().is_some_and(go_module_scopes_cover_packages))
            && (supports_batches
                || (adapter == AdapterKind::Go
                    && capabilities
                        .iter()
                        .any(|capability| capability == "analysis-unit-v1")));
        // A split Go schedule needs a repository-wide witness in addition to
        // each unit's ownership fingerprint. If the witness cannot be built,
        // retain the repository-wide worker fallback instead of publishing a
        // split result whose auxiliary inputs were not proved stable.
        let supports_units = capability_supports_units
            && {
                if input_proof.is_none() {
                    let digest = initial_content_digest.clone().or_else(|| {
                        match fingerprint_scan_inputs(context.root, store_path) {
                            Ok(digest) => Some(digest),
                            Err(error) => {
                                tracing::warn!(%error, "analysis input proof unavailable; using repository worker fallback");
                                None
                            }
                        }
                    });
                    input_proof = digest.map(|digest| {
                        let matching_witness = preflight_inventory
                            .as_ref()
                            .filter(|witness| witness.all_digest == digest)
                            .cloned();
                        Arc::new(AnalysisInputProof::from_parts(digest, matching_witness))
                    });
                }
                input_proof.is_some()
            };
        let rust_inputs = (adapter == AdapterKind::Rust
            && context.cache_mode == ScanCacheMode::Enabled)
            .then(|| {
                let known = preflight_inventory.as_ref();
                current_rust_input_digest(context.root, store_path, known)
            })
            .flatten();
        // Source batches use their context fingerprint and execution digest,
        // and the Rust unit its own inputs, never this whole-repository cache
        // key. Preparing it would hash the runtime and probe its version again
        // for no reusable result. Keep the per-unit execution/input checks and
        // the scan's postflight proof.
        let cache = if context.cache_mode == ScanCacheMode::Enabled
            && !(supports_units && supports_batches)
            && rust_inputs.is_none()
        {
            match prepare_scan_cache_with(
                context.tool_fingerprints,
                ToolOutputCheck::Memoized,
                context.root,
                context.config,
                &[(adapter, spec.clone())],
                store_path,
                profile_plan_id,
                preflight_inventory
                    .as_ref()
                    .map(|witness| witness.paths.as_slice()),
                false,
            )
            .0
            {
                ScanCachePreparation::Ready(plan) => Some(plan),
                ScanCachePreparation::Rejected(_) => None,
            }
        } else {
            None
        };
        let execution_digest = execution_digest(context, &spec, profile_plan_id);
        if !supports_units {
            let unit_id = format!("{}:repository", adapter.name());
            let input_digest = rust_inputs.or_else(|| {
                let semantic = cache.as_ref()?.semantic.as_ref()?;
                Some(semantic.key.clone())
            });
            let checkpoint_key =
                input_digest
                    .zip(execution_digest.as_ref())
                    .map(|(input_digest, execution)| UnitCheckpointKey {
                        unit_id: unit_id.clone(),
                        input_digest,
                        execution_digest: execution.clone(),
                        root_digest: root_digest(context.root),
                        reference_digest: None,
                        lockfile_digest: None,
                        declaration_digest: None,
                    });
            work.push(AnalysisWorkItem {
                read_witness: None,
                key_parts: BTreeMap::new(),
                unit_id,
                request: None,
                checkpoint_key,
                spec,
            });
            scheduled.push(ScheduledAdapter::Ready(work));
            continue;
        }
        if supports_batches {
            let plan = plan.as_ref().expect("unit capability requires a plan");
            let inventory: &[String] = if let Some(witness) = preflight_inventory.as_ref() {
                &witness.paths
            } else {
                if batch_inventory.is_none() {
                    batch_inventory = Some(build_repository_file_inventory(context.root)?);
                }
                &batch_inventory
                    .as_ref()
                    .expect("batch inventory initialized")
                    .paths
            };
            if batch_file_cache.is_none() {
                batch_file_cache = Some(BatchFileDigestCache::new(
                    context.root,
                    store_path,
                    preflight_inventory.as_ref(),
                )?);
            }
            let file_cache = batch_file_cache
                .as_mut()
                .expect("batch file cache initialized");
            // Without an execution digest, no unit gets a key.
            if adapter == AdapterKind::Go
                && context.cache_mode == ScanCacheMode::Enabled
                && execution_digest.is_some()
            {
                file_cache.module_cache = Some(GoModuleCache::of_worker(context.root));
            }
            let adapter_kind = analysis_adapter(adapter);
            let owner_index = UnitOwnerIndex::new(plan, adapter_kind);
            let mut auxiliary_by_unit =
                collect_auxiliary_paths_by_unit(plan, adapter_kind, inventory, &owner_index);
            let batch_contexts = units
                .iter()
                .map(|unit| {
                    let auxiliary_paths = auxiliary_by_unit
                        .remove(unit.id.as_str())
                        .unwrap_or_default();
                    prepare_source_batch_context_indexed(
                        context.root,
                        plan,
                        unit,
                        inventory,
                        &owner_index,
                        file_cache,
                        auxiliary_paths,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            // Only a worker that reports its lockfile reads may have its
            // semantic checkpoints keyed without the lockfile bytes.
            let lockfile_reads = capabilities
                .iter()
                .any(|capability| capability == LOCKFILE_WITNESS_CAPABILITY);
            let mut batch_contexts = batch_contexts;
            for witness in batch_contexts
                .iter_mut()
                .filter_map(|context| context.read_witness.as_mut())
            {
                witness.lockfile_reads = lockfile_reads;
            }
            scheduled.push(ScheduledAdapter::SourceBatches(Box::new(
                SourceBatchSchedule {
                    adapter,
                    spec,
                    units,
                    capabilities,
                    batch_contexts,
                    execution_digest,
                },
            )));
            continue;
        }
        // Persist syntax before the expensive semantic queue. A semantic
        // stage retains the compiler's full dependency context in the worker.
        for stage in ["syntax", "semantic"] {
            for unit in &units {
                let unit_id = format!("{}:{stage}", unit.id);
                // Semantic reuse retains the existing external-dependency
                // proof. Static planning alone cannot certify module caches.
                let input_digest = if stage == "syntax" && adapter == AdapterKind::Go {
                    input_proof.as_ref().map(|proof| {
                        go_syntax_checkpoint_input_digest(
                            proof.expected_content_digest(),
                            &unit.input_fingerprint,
                        )
                    })
                } else {
                    cache
                        .as_ref()
                        .and_then(|plan| plan.semantic.as_ref())
                        .map(|key| key.key.clone())
                };
                let checkpoint_key = if context.cache_mode == ScanCacheMode::Enabled {
                    input_digest
                        .zip(execution_digest.as_ref())
                        .map(|(input, execution)| UnitCheckpointKey {
                            unit_id: unit_id.clone(),
                            input_digest: input,
                            execution_digest: execution.clone(),
                            root_digest: root_digest(context.root),
                            reference_digest: None,
                            lockfile_digest: None,
                            declaration_digest: None,
                        })
                } else {
                    None
                };
                work.push(AnalysisWorkItem {
                    read_witness: None,
                    key_parts: BTreeMap::new(),
                    unit_id,
                    checkpoint_key,
                    spec: spec.clone(),
                    request: Some(json!({
                        "contract_version":"depgraph-analysis-unit-v1", "unit_id":unit.id,
                        "adapter":adapter.name(), "unit_root":unit.unit_root,
                        "source_paths":unit.source_paths, "stage":stage,
                    })),
                });
            }
        }
        scheduled.push(ScheduledAdapter::Ready(work));
    }

    // Decide ownership, loader scope, estimates, and parallelism for every
    // source-batch adapter at once, before any worker starts. The decision is
    // a pure function of the discovery plan, budgets, boundaries, sizes, and
    // the worker context closure; it never reads file contents.
    let (mut split_plan, split_input) = {
        let mut boundaries = Vec::new();
        let mut contexts = BTreeMap::new();
        for entry in &scheduled {
            let ScheduledAdapter::SourceBatches(schedule) = entry else {
                continue;
            };
            let SourceBatchSchedule {
                adapter,
                units,
                capabilities,
                batch_contexts,
                ..
            } = schedule.as_ref();
            let Some(boundary) =
                AnalysisAdapterBoundary::for_capabilities(analysis_adapter(*adapter), capabilities)
            else {
                continue;
            };
            boundaries.push(boundary);
            for (unit, batch_context) in units.iter().zip(batch_contexts) {
                contexts.insert(unit.id.clone(), batch_context.source_context_paths.clone());
            }
        }
        match (plan.as_ref(), boundaries.is_empty()) {
            (Some(plan), false) => {
                let sizes = measure_source_sizes(context.root, plan)?;
                let input = AnalysisSplitInput::new(
                    AnalysisSplitBudget::from_config(context.config),
                    boundaries,
                )
                .with_sizes(sizes)
                .with_contexts(contexts);
                (Some(plan_analysis_split(plan, &input)?), Some(input))
            }
            _ => (None, None),
        }
    };

    let mut work = Vec::new();
    let mut execution_unit_ids = Vec::new();
    let mut resplit_adapters = Vec::new();
    for entry in scheduled {
        match entry {
            ScheduledAdapter::Ready(items) => {
                execution_unit_ids.extend(items.iter().map(|_| None));
                work.extend(items);
            }
            ScheduledAdapter::SourceBatches(schedule) => {
                let SourceBatchSchedule {
                    adapter,
                    spec,
                    units,
                    batch_contexts,
                    execution_digest,
                    ..
                } = *schedule;
                let split_plan = split_plan
                    .as_ref()
                    .expect("source batches require a split plan");
                for (execution_unit_id, item) in source_batch_work_items(
                    context,
                    split_plan,
                    adapter,
                    &spec,
                    &units,
                    &batch_contexts,
                    execution_digest.as_deref(),
                ) {
                    execution_unit_ids.push(Some(execution_unit_id));
                    work.push(item);
                }
                resplit_adapters.push(ResplitAdapter {
                    adapter,
                    spec,
                    unit_ids: units.iter().map(|unit| unit.id.clone()).collect(),
                    batch_contexts,
                    execution_digest,
                });
            }
        }
    }
    let mut resplit = split_input.map(|split_input| AnalysisResplitContext {
        split_input,
        adapters: resplit_adapters,
        refinement_cache: None,
    });
    if context.cache_mode == ScanCacheMode::Enabled
        && let (Some(path), Some(proof), Some(plan), Some(current), Some(resplit)) = (
            store_path,
            input_proof.as_ref(),
            plan.as_ref(),
            split_plan.as_mut(),
            resplit.as_mut(),
        )
        && resplit
            .adapters
            .iter()
            .all(|adapter| adapter.execution_digest.is_some())
    {
        // Bind hints to the original deterministic plan, all input contents,
        // worker/toolchain identities and the root. A changed witness starts
        // from the original plan; stale hints cannot change unit ownership.
        let key = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&json!({
                "contract": "depgraph-analysis-refinements-v1",
                "plan": current.split_plan_id,
                "input": proof.expected_content_digest,
                "root": root_digest(context.root),
                "units": work.iter().map(|item| &item.checkpoint_key).collect::<Vec<_>>(),
            }))?)
        );
        if let Ok(cache) = UnitCheckpointStore::open(path, context.config.scan.max_protocol_bytes) {
            if let Ok(Some(refinements)) = cache.read_refinements(&key) {
                let mut input = resplit.split_input.clone();
                input.refinements = refinements;
                if let Ok(restored) = plan_analysis_split(plan, &input)
                    && restored.unsplittable_refinements.is_empty()
                {
                    let ids = restored
                        .execution_units
                        .iter()
                        .map(|unit| unit.id.clone())
                        .collect();
                    let replacements = resplit.work_items(context, plan, &restored, &ids);
                    let mut ready_work = Vec::new();
                    for (id, item) in execution_unit_ids.drain(..).zip(work.drain(..)) {
                        if id.is_none() {
                            ready_work.push(item);
                        }
                    }
                    execution_unit_ids.extend(ready_work.iter().map(|_| None));
                    work.extend(ready_work);
                    for (id, item) in replacements {
                        execution_unit_ids.push(Some(id));
                        work.push(item);
                    }
                    *current = restored;
                }
            }
            resplit.refinement_cache = Some((cache, key));
        }
    }
    let module_cache = batch_file_cache.and_then(|files| files.module_cache);
    if let (Some(proof), Some(module_cache)) = (&input_proof, module_cache) {
        proof.module_cache.get_or_init(|| module_cache);
    }
    Ok(AnalysisSchedule {
        plan,
        plan_matches_preflight_inventory,
        split_plan,
        work,
        execution_unit_ids,
        input_proof,
        resplit,
    })
}

fn analysis_adapter(adapter: AdapterKind) -> AnalysisAdapter {
    match adapter {
        AdapterKind::Rust => AnalysisAdapter::Rust,
        AdapterKind::Go => AnalysisAdapter::Go,
        AdapterKind::Web => AnalysisAdapter::Web,
    }
}

#[derive(Clone)]
struct SourceBatchContext {
    context_fingerprint: String,
    /// Web only: what a checkpoint key binding the worker's reads holds.
    read_witness: Option<BatchReadWitness>,
    semantic_reusable: bool,
    /// Go only: the external modules in the module cache, when it takes them
    /// to prove the typed and semantic inputs.
    go_modules: Option<String>,
    // The fingerprint includes manifests and other inputs, but worker
    // context_paths contains source files only. Keep this source-only closure
    // separately so workers can resolve imports owned by another unit without
    // widening their emitted scope.
    source_context_paths: Vec<String>,
    auxiliary_paths: Vec<String>,
}

/// Build the split plan the scheduler would use for workers that have not
/// negotiated loader scope, with the worker context closure of every
/// source-batch unit.
#[cfg(test)]
fn split_plan_for_module_loader_workers(
    root: &Path,
    config: &crate::Config,
    plan: &AnalysisPlan,
    store_path: Option<&Path>,
) -> Result<(AnalysisSplitPlan, BTreeMap<String, SourceBatchContext>)> {
    split_plan_for_boundaries(
        root,
        config,
        plan,
        store_path,
        AnalysisAdapterBoundary::module_loader_defaults(),
    )
}

/// Build the split plan the scheduler would use for the given worker
/// boundaries, with the worker context closure of every source-batch unit.
#[cfg(test)]
fn split_plan_for_boundaries(
    root: &Path,
    config: &crate::Config,
    plan: &AnalysisPlan,
    store_path: Option<&Path>,
    boundaries: Vec<AnalysisAdapterBoundary>,
) -> Result<(AnalysisSplitPlan, BTreeMap<String, SourceBatchContext>)> {
    split_plan_and_input_for_boundaries(root, config, plan, store_path, boundaries)
        .map(|(split_plan, contexts, _)| (split_plan, contexts))
}

#[cfg(test)]
fn split_plan_and_input_for_boundaries(
    root: &Path,
    config: &crate::Config,
    plan: &AnalysisPlan,
    store_path: Option<&Path>,
    boundaries: Vec<AnalysisAdapterBoundary>,
) -> Result<(
    AnalysisSplitPlan,
    BTreeMap<String, SourceBatchContext>,
    AnalysisSplitInput,
)> {
    let inventory = build_repository_file_inventory(root)?;
    let mut contexts = BTreeMap::new();
    let mut batch_contexts = BTreeMap::new();
    let mut adapters = BTreeSet::new();
    for unit in plan.executable_units() {
        if !matches!(unit.adapter, AnalysisAdapter::Go | AnalysisAdapter::Web) {
            continue;
        }
        adapters.insert(unit.adapter);
        let context = prepare_source_batch_context(root, plan, unit, &inventory.paths, store_path)?;
        contexts.insert(unit.id.clone(), context.source_context_paths.clone());
        batch_contexts.insert(unit.id.clone(), context);
    }
    // Production only declares boundaries for adapters whose worker negotiated
    // source batches; mirror that with the adapters the plan actually contains.
    let boundaries = boundaries
        .into_iter()
        .filter(|boundary| adapters.contains(&boundary.adapter))
        .collect();
    let input = AnalysisSplitInput::new(AnalysisSplitBudget::from_config(config), boundaries)
        .with_sizes(measure_source_sizes(root, plan)?)
        .with_contexts(contexts);
    Ok((plan_analysis_split(plan, &input)?, batch_contexts, input))
}

#[cfg(test)]
fn source_batch_requests(
    root: &Path,
    config: &crate::Config,
    plan: &AnalysisPlan,
    unit: &AnalysisUnit,
    stage: &str,
    store_path: Option<&Path>,
) -> Result<Vec<serde_json::Value>> {
    let (split_plan, contexts) =
        split_plan_for_module_loader_workers(root, config, plan, store_path)?;
    let stage = match stage {
        "syntax" => AnalysisStage::Syntax,
        "typed" => AnalysisStage::Typed,
        _ => AnalysisStage::Semantic,
    };
    Ok(
        source_batch_requests_for_stage(&split_plan, unit, stage, &contexts[&unit.id], false)
            .into_iter()
            .map(|(_, request)| request)
            .collect(),
    )
}

#[cfg(test)]
fn prepare_source_batch_context(
    root: &Path,
    plan: &AnalysisPlan,
    unit: &AnalysisUnit,
    inventory: &[String],
    store_path: Option<&Path>,
) -> Result<SourceBatchContext> {
    let owner_index = UnitOwnerIndex::new(plan, unit.adapter);
    let mut file_cache = BatchFileDigestCache::new(root, store_path, None)?;
    let mut auxiliary_by_unit =
        collect_auxiliary_paths_by_unit(plan, unit.adapter, inventory, &owner_index);
    let auxiliary_paths = auxiliary_by_unit
        .remove(unit.id.as_str())
        .unwrap_or_default();
    prepare_source_batch_context_indexed(
        root,
        plan,
        unit,
        inventory,
        &owner_index,
        &mut file_cache,
        auxiliary_paths,
    )
}

fn prepare_source_batch_context_indexed(
    root: &Path,
    plan: &AnalysisPlan,
    unit: &AnalysisUnit,
    inventory: &[String],
    owner_index: &UnitOwnerIndex<'_>,
    file_cache: &mut BatchFileDigestCache,
    auxiliary_paths: Vec<String>,
) -> Result<SourceBatchContext> {
    let BatchContextFingerprint {
        context: context_fingerprint,
        worker_context_paths: source_context_paths,
        dependency_witness_paths,
        read_witness,
    } = batch_context_fingerprint_indexed(plan, unit, inventory, owner_index, file_cache)?;
    // Compiler inputs outside the repository need their own content proof.
    // Go's conservative witness permits local and workspace dependencies
    // and declines reuse for unproved module-cache inputs. Those are proved
    // by their bytes, for the unit's own closure: no other module takes part
    // in its load, whether it can be proved or not.
    // Web's compiler host
    // resolves from the repository inventory and its bundled standard library.
    let (context_fingerprint, semantic_reusable, go_modules) = if unit.adapter.as_str() == "go" {
        let witness = compute_go_dependency_witness(root, &dependency_witness_paths);
        let payload = serde_json::to_vec(&json!({
            "contract":"analysis-go-context-v1", "context":context_fingerprint,
            "dependencies":witness.fingerprint(),
        }))?;
        let go_modules = file_cache
            .module_cache
            .as_mut()
            .filter(|_| !witness.is_cacheable() && !has_go_workspace(root))
            .map(|modules| {
                let paths = go_module_witness_paths(unit, inventory, owner_index);
                compute_go_module_witness(root, &paths, modules)
            })
            .filter(GoDependencyWitness::is_cacheable)
            .map(|witness| witness.fingerprint().to_owned());
        (
            format!("{:x}", Sha256::digest(payload)),
            witness.is_cacheable() || go_modules.is_some(),
            go_modules,
        )
    } else {
        (context_fingerprint, true, None)
    };
    Ok(SourceBatchContext {
        context_fingerprint,
        read_witness,
        semantic_reusable,
        go_modules,
        source_context_paths,
        auxiliary_paths,
    })
}

fn collect_auxiliary_paths_by_unit<'a>(
    plan: &'a AnalysisPlan,
    adapter: AnalysisAdapter,
    inventory: &[String],
    owner_index: &UnitOwnerIndex<'a>,
) -> HashMap<&'a str, Vec<String>> {
    let mut by_unit = HashMap::<&'a str, Vec<String>>::new();
    if adapter == AnalysisAdapter::Go {
        for path in inventory {
            let relevant = path.ends_with(".s")
                || path.ends_with(".S")
                || path.as_str() == "go.mod"
                || path.ends_with("/go.mod")
                || path.as_str() == "go.work";
            if !relevant {
                continue;
            }
            if let Some(owner) = owner_index.owner(path) {
                // The repository-root go.work is read from the scan root
                // by every Go unit, but the worker contract only permits
                // it as an owned auxiliary for a repository-root unit.
                if path.as_str() == "go.work" && owner.unit_root != "." {
                    continue;
                }
                by_unit
                    .entry(owner.id.as_str())
                    .or_default()
                    .push(path.clone());
            }
        }
        return by_unit;
    }
    // The value is the unit that owns the path when no unit root contains it.
    // Every unit below a lockfile or TypeScript config reads it, so the first
    // reader reports for all of them.
    let mut relevant_paths = HashMap::<&str, Option<&'a AnalysisUnit>>::new();
    for candidate in &plan.units {
        if candidate.adapter != adapter {
            continue;
        }
        for manifest in &candidate.manifest_paths {
            relevant_paths.entry(manifest.as_str()).or_default();
        }
        if adapter != AnalysisAdapter::Web || !candidate.is_executable() {
            continue;
        }
        for config in &candidate.config_paths {
            if crate::analysis_plan::is_web_shared_metadata(config) {
                relevant_paths
                    .entry(config.as_str())
                    .or_insert(Some(candidate));
            } else if is_web_framework_config_path(config) {
                relevant_paths.entry(config.as_str()).or_default();
            }
        }
    }
    if adapter == AnalysisAdapter::Web {
        for style in inventory.iter().filter(|path| is_web_style_path(path)) {
            relevant_paths.entry(style.as_str()).or_default();
        }
    }
    let mut has_astro_source = HashMap::<&str, bool>::new();
    let mut is_component_image = |path: &str, owner: &'a AnalysisUnit| {
        is_svg_path(path)
            && *has_astro_source
                .entry(owner.id.as_str())
                .or_insert_with(|| owner.source_paths.iter().any(|path| is_astro_path(path)))
    };
    for path in inventory {
        let owner = match relevant_paths.get(path.as_str()) {
            Some(reader) => owner_index.owner(path).or(*reader),
            None if adapter == AnalysisAdapter::Web => owner_index
                .owner(path)
                .filter(|owner| is_component_image(path, owner)),
            None => None,
        };
        if let Some(owner) = owner {
            by_unit
                .entry(owner.id.as_str())
                .or_default()
                .push(path.clone());
        }
    }
    by_unit
}

/// Configs whose static literals the Web worker reads for route discovery.
fn is_web_framework_config_path(path: &str) -> bool {
    matches!(
        web_config_stem(path),
        Some("next" | "astro" | "vite" | "tanstack" | "router")
    ) || path.rsplit('/').next() == Some("tsr.config.json")
}

/// Configs that can also declare virtual routes, which are semantic output.
fn is_web_route_config_path(path: &str) -> bool {
    matches!(web_config_stem(path), Some("vite" | "tanstack" | "router"))
}

/// Styles that the Web worker checks for references that it does not follow.
fn is_web_style_path(path: &str) -> bool {
    has_web_extension(path, &["css", "less", "sass", "scss"])
}

/// Images that an Astro file can use as components.
fn is_svg_path(path: &str) -> bool {
    has_web_extension(path, &["svg"])
}

fn is_astro_path(path: &str) -> bool {
    has_web_extension(path, &["astro"])
}

/// The config that names the files of the content collections of Astro.
fn is_content_config_path(path: &str) -> bool {
    web_config_stem(path) == Some("content")
        || path
            .rsplit_once('/')
            .is_some_and(|(directory, _)| directory.rsplit('/').next() == Some("content"))
            && web_script_stem(path) == Some("config")
}

/// Files that the loaders of Astro read.
fn is_content_entry_path(path: &str) -> bool {
    has_web_extension(path, &["json", "md", "mdx", "yaml", "yml"])
}

/// A name such as `.css` has no extension for the worker.
fn has_web_extension(path: &str, extensions: &[&str]) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && extensions
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

fn web_config_stem(path: &str) -> Option<&str> {
    web_script_stem(path)?.strip_suffix(".config")
}

fn web_script_stem(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (stem, extension) = name.rsplit_once('.')?;
    matches!(
        extension,
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts"
    )
    .then_some(stem)
}

fn source_batch_auxiliary_paths(
    adapter: AnalysisAdapter,
    stage: AnalysisStage,
    index: u64,
    context: &SourceBatchContext,
) -> Vec<String> {
    if index != 0 {
        return Vec::new();
    }
    if stage == AnalysisStage::Syntax {
        return context
            .auxiliary_paths
            .iter()
            .filter(|path| !is_svg_path(path))
            .cloned()
            .collect();
    }
    if adapter != AnalysisAdapter::Web || stage != AnalysisStage::Semantic {
        return Vec::new();
    }
    // Static virtual-route declarations belong to semantic output. Assign
    // their already-fingerprinted config witnesses to the first semantic
    // batch as well; other auxiliary dependencies remain syntax-owned.
    web_route_config_paths(context).cloned().collect()
}

/// Longer lists of images are left out, so that a request of a package with a
/// large icon set stays below the size that the worker accepts.
const MAX_COMPONENT_IMAGE_BYTES: usize = 256 * 1024;

/// Images that the Web worker may turn into components of an Astro page.
fn component_images(context: &SourceBatchContext) -> Vec<String> {
    let images = context
        .auxiliary_paths
        .iter()
        .filter(|path| is_svg_path(path))
        .cloned()
        .collect::<Vec<_>>();
    if images.iter().map(String::len).sum::<usize>() > MAX_COMPONENT_IMAGE_BYTES {
        return Vec::new();
    }
    images
}

/// The batch that owns the images of its unit. The worker builds the graph of
/// Astro only in a batch with a page, and one batch has to own a component.
fn component_image_batch(unit: &AnalysisUnit, batches: &[&AnalysisExecutionUnit]) -> Option<u64> {
    let default_pages = crate::analysis_plan::join_relative(&unit.unit_root, "src/pages")?;
    batches
        .iter()
        .flat_map(|batch| {
            let paths = batch.ownership.source_paths.iter();
            paths.map(|path| (path, batch.batch_index))
        })
        .filter(|(path, _)| is_astro_path(path))
        .map(|(path, index)| (astro_page_rank(path, &default_pages), index))
        .min()
        .map(|(_, index)| index)
}

/// How likely an Astro file is a page, where 0 is the most likely. Without the
/// config, a `srcDir` shows only in the names of the directories.
fn astro_page_rank(path: &str, default_pages: &str) -> u8 {
    let in_default_pages = crate::analysis_plan::is_within(path, default_pages);
    let page = if in_default_pages {
        &path[default_pages.len()..]
    } else {
        // The directory can be at the root of the repository.
        match path
            .strip_prefix("pages/")
            .or_else(|| Some(path.split_once("/pages/")?.1))
        {
            Some(page) => page,
            None => return 2,
        }
    };
    match (has_private_name(page), in_default_pages) {
        (true, _) => 2,
        (false, true) => 0,
        (false, false) => 1,
    }
}

/// Whether Astro gives a file below `pages` no route.
fn has_private_name(page: &str) -> bool {
    page.split('/')
        .any(|name| name.starts_with('_') || (name.starts_with('.') && name != ".well-known"))
}

fn web_route_config_paths(context: &SourceBatchContext) -> impl Iterator<Item = &String> {
    context
        .auxiliary_paths
        .iter()
        .filter(|path| is_web_route_config_path(path))
}

/// The files a batch may read without emitting them. The Go typed stage
/// currently receives its own sources; the loader scope in `split` describes
/// the module the worker actually loads. Every Web batch also receives the
/// route configs that one of them emits, because only batches that compiled the
/// same project can be joined. A unit without sources keeps an empty context.
fn source_batch_context_paths(
    unit: &AnalysisUnit,
    stage: AnalysisStage,
    context: &SourceBatchContext,
) -> Vec<String> {
    match (unit.adapter, stage) {
        (AnalysisAdapter::Web, _) if !unit.source_paths.is_empty() => {
            let mut paths = context.source_context_paths.clone();
            paths.extend(web_route_config_paths(context).cloned());
            paths.sort();
            paths.dedup();
            paths
        }
        (AnalysisAdapter::Go, AnalysisStage::Typed) => unit.source_paths.clone(),
        (AnalysisAdapter::Go | AnalysisAdapter::Web, _) => context.source_context_paths.clone(),
        _ => unit.source_paths.clone(),
    }
}

/// Turn the execution units the split plan decided for one logical unit and
/// stage into v2 worker requests. Source ownership and chunk identity stay
/// stable; Web configuration witnesses are assigned to their emitting stage.
/// A worker that
/// advertises `analysis-loader-scope-v1` additionally receives the `split`
/// binding with the loader target it must honour or reject.
fn source_batch_requests_for_stage(
    split_plan: &AnalysisSplitPlan,
    unit: &AnalysisUnit,
    stage: AnalysisStage,
    context: &SourceBatchContext,
    loader_scope_negotiated: bool,
) -> Vec<(String, serde_json::Value)> {
    let stage_name = stage.as_str();
    let context_paths = source_batch_context_paths(unit, stage, context);
    let execution_units = split_plan.execution_units_for(&unit.id, stage);
    let image_batch = (stage == AnalysisStage::Semantic)
        .then(|| component_image_batch(unit, &execution_units))
        .flatten();
    execution_units
        .into_iter()
        .map(|execution_unit| {
            let paths = &execution_unit.ownership.source_paths;
            let chunk_id = depgraph_protocol::stable_id_from_value(
                "analysis-chunk",
                &json!({"contract":SOURCE_BATCH_CONTRACT,"unit":unit.id,"stage":stage_name,"paths":paths}),
            );
            let index = execution_unit.batch_index;
            let mut auxiliary_paths = source_batch_auxiliary_paths(unit.adapter, stage, index, context);
            if image_batch == Some(index) {
                auxiliary_paths.extend(component_images(context));
                auxiliary_paths.sort();
            }
            let mut request = json!({
                "contract_version":SOURCE_BATCH_CONTRACT,"unit_id":unit.id,"adapter":unit.adapter.as_str(),
                "unit_root":unit.unit_root,"source_paths":paths,"context_paths":context_paths,
                "auxiliary_paths":auxiliary_paths,
                "context_fingerprint":context.context_fingerprint,"stage":stage_name,
                "chunk_id":chunk_id,"chunk_index":index,"chunk_count":execution_unit.batch_count,
            });
            if loader_scope_negotiated
                && let Some(object) = request.as_object_mut()
                && let Ok(binding) =
                    serde_json::to_value(execution_unit.binding(&split_plan.split_plan_id))
            {
                object.insert("split".to_owned(), binding);
            }
            (execution_unit.id.clone(), request)
        })
        .collect()
}

struct UnitOwnerIndex<'a> {
    units_by_id: HashMap<&'a str, &'a AnalysisUnit>,
    by_root: HashMap<&'a str, (usize, &'a AnalysisUnit)>,
    by_manifest: HashMap<&'a str, &'a AnalysisUnit>,
}

impl<'a> UnitOwnerIndex<'a> {
    fn new(plan: &'a AnalysisPlan, adapter: AnalysisAdapter) -> Self {
        let units_by_id = plan
            .units
            .iter()
            .map(|unit| (unit.id.as_str(), unit))
            .collect();
        let mut by_root = HashMap::new();
        let mut by_manifest = HashMap::new();
        for (candidate_index, unit) in plan
            .executable_units()
            .into_iter()
            .filter(|unit| unit.adapter == adapter)
            .enumerate()
        {
            // `max_by_key` breaks ties in favor of the LAST candidate in order.
            by_root.insert(unit.unit_root.as_str(), (candidate_index, unit));
            // `.find(...)` breaks ties in favor of the FIRST matching candidate.
            for manifest in &unit.manifest_paths {
                by_manifest.entry(manifest.as_str()).or_insert(unit);
            }
        }
        Self {
            units_by_id,
            by_root,
            by_manifest,
        }
    }

    fn unit(&self, id: &str) -> Option<&'a AnalysisUnit> {
        self.units_by_id.get(id).copied()
    }

    fn owner(&self, path: &str) -> Option<&'a AnalysisUnit> {
        for (slash, _) in path.rmatch_indices('/') {
            let prefix = &path[..slash];
            if prefix.len() >= 2
                && let Some(&(_, unit)) = self.by_root.get(prefix)
            {
                return Some(unit);
            }
        }
        let len1 = (path.as_bytes().get(1) == Some(&b'/'))
            .then(|| &path[..1])
            .filter(|prefix| *prefix != ".")
            .and_then(|prefix| self.by_root.get(prefix).copied());
        let root = self.by_root.get(".").copied();
        match (len1, root) {
            (Some((left_idx, left)), Some((right_idx, right))) => {
                Some(if right_idx > left_idx { right } else { left })
            }
            (Some((_, unit)), None) | (None, Some((_, unit))) => Some(unit),
            (None, None) => self.by_manifest.get(path).copied(),
        }
    }

    /// Equivalent to `owner(&format!("{unit_root}/_"))` without allocating.
    fn owner_of_unit_root(&self, unit_root: &str) -> Option<&'a AnalysisUnit> {
        if unit_root.len() >= 2
            && let Some(&(_, unit)) = self.by_root.get(unit_root)
        {
            return Some(unit);
        }
        for (slash, _) in unit_root.rmatch_indices('/') {
            let prefix = &unit_root[..slash];
            if prefix.len() >= 2
                && let Some(&(_, unit)) = self.by_root.get(prefix)
            {
                return Some(unit);
            }
        }
        let len1 = if unit_root.len() == 1 {
            Some(unit_root)
        } else if unit_root.as_bytes().get(1) == Some(&b'/') {
            Some(&unit_root[..1])
        } else {
            None
        }
        .filter(|prefix| *prefix != ".")
        .and_then(|prefix| self.by_root.get(prefix).copied());
        let root = self.by_root.get(".").copied();
        match (len1, root) {
            (Some((left_idx, left)), Some((right_idx, right))) => {
                Some(if right_idx > left_idx { right } else { left })
            }
            (Some((_, unit)), None) | (None, Some((_, unit))) => Some(unit),
            (None, None) => None,
        }
    }
}

struct BatchFileDigestCache {
    root: PathBuf,
    canonical_root: PathBuf,
    store_path: Option<PathBuf>,
    store_wal: Option<OsString>,
    store_shm: Option<OsString>,
    digests: HashMap<String, Option<[u8; 32]>>,
    buffer: Vec<u8>,
    /// Absent when no checkpoint can use a proof of the external Go modules.
    module_cache: Option<GoModuleCache>,
}

impl BatchFileDigestCache {
    fn new(
        root: &Path,
        store_path: Option<&Path>,
        preflight: Option<&PreflightInventorySnapshot>,
    ) -> Result<Self> {
        let canonical_root = root.canonicalize()?;
        let (store_path, store_wal, store_shm) = match store_path {
            Some(store) => (
                Some(store.to_path_buf()),
                Some(OsString::from(format!("{}-wal", store.display()))),
                Some(OsString::from(format!("{}-shm", store.display()))),
            ),
            None => (None, None, None),
        };
        let mut digests = HashMap::new();
        if let Some(witness) = preflight {
            digests.reserve(witness.files.len());
            let mut confined_parents = HashMap::<&str, bool>::new();
            confined_parents.insert("", true);
            for (path, file) in &witness.files {
                if file.is_symlink || path == ".." || path.starts_with('/') {
                    continue;
                }
                let parent = path.rsplit_once('/').map_or("", |(dir, _)| dir);
                let parent_confined = *confined_parents.entry(parent).or_insert_with(|| {
                    canonical_root
                        .join(parent)
                        .canonicalize()
                        .is_ok_and(|dir| dir.starts_with(&canonical_root))
                });
                if parent_confined {
                    digests.insert(path.clone(), Some(file.sha256));
                }
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            canonical_root,
            store_path,
            store_wal,
            store_shm,
            digests,
            buffer: Vec::new(),
            module_cache: None,
        })
    }

    fn is_store_artifact(&self, absolute: &Path) -> bool {
        let Some(store) = self.store_path.as_deref() else {
            return false;
        };
        absolute == store
            || self
                .store_wal
                .as_deref()
                .is_some_and(|wal| absolute.as_os_str() == wal)
            || self
                .store_shm
                .as_deref()
                .is_some_and(|shm| absolute.as_os_str() == shm)
    }

    fn digest_for(&mut self, relative: &str) -> Result<Option<[u8; 32]>> {
        if let Some(&cached) = self.digests.get(relative) {
            return Ok(cached);
        }
        let absolute = self.root.join(relative);
        let canonical = absolute.canonicalize()?;
        if !canonical.starts_with(&self.canonical_root) {
            anyhow::bail!("analysis context escapes repository root");
        }
        if !canonical.is_file() {
            self.digests.insert(relative.to_owned(), None);
            return Ok(None);
        }
        let mut file = std::fs::File::open(canonical)?;
        let mut content = Sha256::new();
        if self.buffer.is_empty() {
            self.buffer.resize(64 * 1024, 0);
        }
        loop {
            let count = file.read(&mut self.buffer)?;
            if count == 0 {
                break;
            }
            content.update(&self.buffer[..count]);
        }
        let digest: [u8; 32] = content.finalize().into();
        self.digests.insert(relative.to_owned(), Some(digest));
        Ok(Some(digest))
    }
}

/// The unit, its local dependencies, and the units around their roots.
fn worker_closure_ids<'a>(
    unit: &'a AnalysisUnit,
    owner_index: &UnitOwnerIndex<'a>,
) -> BTreeSet<&'a str> {
    let mut worker_ids = BTreeSet::from([unit.id.as_str()]);
    let mut pending = crate::analysis_plan::input_dependency_ids(unit)
        .map(String::as_str)
        .collect::<Vec<_>>();
    while let Some(id) = pending.pop() {
        if worker_ids.insert(id)
            && let Some(dependency) = owner_index.unit(id)
        {
            pending
                .extend(crate::analysis_plan::input_dependency_ids(dependency).map(String::as_str));
        }
    }
    let owned_contexts = worker_ids
        .iter()
        .filter_map(|id| owner_index.unit(id))
        .filter_map(|dependency| owner_index.owner_of_unit_root(&dependency.unit_root))
        .map(|owner| owner.id.as_str())
        .collect::<Vec<_>>();
    worker_ids.extend(owned_contexts);
    worker_ids
}

/// The manifests that decide which external modules a Go unit is loaded with:
/// those of its closure. The worker loads with `-mod=readonly`, so files in
/// `vendor` directories take no part.
fn go_module_witness_paths(
    unit: &AnalysisUnit,
    inventory: &[String],
    owner_index: &UnitOwnerIndex<'_>,
) -> Vec<String> {
    let closure = worker_closure_ids(unit, owner_index);
    inventory
        .iter()
        .filter(|path| {
            matches!(path.rsplit('/').next(), Some("go.mod" | "go.sum"))
                && !path.split('/').any(|part| part == "vendor")
                && (unit.manifest_paths.binary_search(path).is_ok()
                    || unit.config_paths.binary_search(path).is_ok()
                    || (owner_index.owner(path))
                        .is_some_and(|owner| closure.contains(owner.id.as_str())))
        })
        .cloned()
        .collect()
}

/// Whether the worker may load modules of `root` as a Go workspace. Go also
/// loads modules there that no checksum file lists, so nothing names all that
/// it may read. The worker finds the file whether the inventory has it or not.
fn has_go_workspace(root: &Path) -> bool {
    !matches!(root.join("go.work").try_exists(), Ok(false))
}

/// Bind syntax reuse to the logical unit and its dependency context, including
/// assembly, embedded assets and unclassified inputs. An unrelated module can
/// change without discarding an otherwise valid unit checkpoint.
fn batch_context_fingerprint_indexed(
    plan: &AnalysisPlan,
    unit: &AnalysisUnit,
    inventory: &[String],
    owner_index: &UnitOwnerIndex<'_>,
    file_cache: &mut BatchFileDigestCache,
) -> Result<BatchContextFingerprint> {
    // Keep the worker's compiler context separate from the conservative
    // fingerprint context. An unknown dependency invalidates every same
    // adapter checkpoint, but it does not prove that every same-adapter
    // module belongs in the worker's local module closure. Passing that
    // conservative superset as Go context_paths makes the worker reject the
    // request before it can emit the owned source graph.
    let worker_ids = worker_closure_ids(unit, owner_index);
    let mut fingerprint_ids = worker_ids.clone();
    if unit.unknown_dependencies {
        fingerprint_ids.extend(
            plan.units
                .iter()
                .filter(|candidate| candidate.adapter == unit.adapter)
                .map(|candidate| candidate.id.as_str()),
        );
    }
    let mut digest = Sha256::new();
    digest.update(b"depgraph-unit-context-v2\0");
    digest.update(unit.input_fingerprint.as_bytes());
    // The same context without declarations and witnessed lockfile bytes,
    // and a digest of every witnessed lockfile the worker can read here.
    let witness_neutral = unit.witness_neutral.0.as_ref();
    let mut neutral = witness_neutral.map(|neutral_input| {
        let mut neutral = Sha256::new();
        neutral.update(b"depgraph-unit-context-witness-neutral-v1\0");
        neutral.update(neutral_input.input_fingerprint.as_bytes());
        neutral
    });
    let mut lockfile_bytes = Sha256::new();
    lockfile_bytes.update(b"depgraph-web-lockfile-bytes-v1\0");
    let mut worker_context_paths = Vec::new();
    let mut dependency_witness_paths = Vec::new();
    let has_store_path = file_cache.store_path.is_some();
    let reads_content = unit
        .source_paths
        .iter()
        .any(|path| is_content_config_path(path));
    for path in inventory {
        if has_store_path {
            let absolute = file_cache.root.join(path);
            if file_cache.is_store_artifact(&absolute) {
                continue;
            }
        }
        let witnessed_lockfile =
            neutral.is_some() && crate::analysis_plan::is_web_witnessed_lockfile(path);
        if witnessed_lockfile {
            let file_digest = file_cache.digest_for(path)?;
            lockfile_bytes.update((path.len() as u64).to_le_bytes());
            lockfile_bytes.update(path.as_bytes());
            match &file_digest {
                Some(file_digest) => {
                    lockfile_bytes.update([1]);
                    lockfile_bytes.update(file_digest);
                }
                None => lockfile_bytes.update([0]),
            }
        }
        let belongs = path_belongs_to_adapter(path, unit.adapter);
        let owner = belongs.then(|| owner_index.owner(path)).flatten();
        let fingerprint_owned =
            owner.is_some_and(|owner| fingerprint_ids.contains(owner.id.as_str()));
        // The compiler types an imported JSON file, which can lie outside every Web unit.
        let unowned_json = unit.adapter == AnalysisAdapter::Web
            && path.ends_with(".json")
            && owner.is_none_or(|owner| owner.adapter != AnalysisAdapter::Web);
        if !fingerprint_owned
            && !unowned_json
            && unit.manifest_paths.binary_search(path).is_err()
            && unit.config_paths.binary_search(path).is_err()
        {
            // A loader can name files outside the unit. Only their paths count.
            if reads_content && is_content_entry_path(path) {
                for digest in neutral.iter_mut().chain(std::iter::once(&mut digest)) {
                    digest.update(b"content-entry");
                    digest.update((path.len() as u64).to_le_bytes());
                    digest.update(path.as_bytes());
                }
            }
            continue;
        }
        let Some(file_digest) = file_cache.digest_for(path)? else {
            continue;
        };
        if let Some(neutral) = neutral.as_mut() {
            neutral.update((path.len() as u64).to_le_bytes());
            neutral.update(path.as_bytes());
            if witnessed_lockfile {
                neutral.update(b"lockfile-bound-by-read-witness");
            } else {
                neutral.update(file_digest);
            }
        }
        dependency_witness_paths.push(path.clone());
        let worker_owned = owner.is_some_and(|owner| worker_ids.contains(owner.id.as_str()));
        if worker_owned && source_path_belongs_to_adapter(path, unit.adapter) {
            worker_context_paths.push(path.clone());
        }
        digest.update((path.len() as u64).to_le_bytes());
        digest.update(path.as_bytes());
        digest.update(file_digest);
    }
    Ok(BatchContextFingerprint {
        context: format!("{:x}", digest.finalize()),
        worker_context_paths,
        dependency_witness_paths,
        read_witness: neutral
            .zip(witness_neutral)
            .map(|(neutral, neutral_input)| BatchReadWitness {
                neutral_context: format!("{:x}", neutral.finalize()),
                lockfile_bytes: format!("{:x}", lockfile_bytes.finalize()),
                declarations: neutral_input.declarations.clone(),
                lockfile_reads: false,
            }),
    })
}

struct BatchContextFingerprint {
    context: String,
    worker_context_paths: Vec<String>,
    dependency_witness_paths: Vec<String>,
    read_witness: Option<BatchReadWitness>,
}

#[derive(Clone)]
struct BatchReadWitness {
    neutral_context: String,
    lockfile_bytes: String,
    declarations: String,
    /// The worker reports the lockfile facts its semantic runs read.
    lockfile_reads: bool,
}

fn go_module_scopes_cover_packages(plan: &AnalysisPlan) -> bool {
    let units = plan
        .executable_units()
        .into_iter()
        .filter(|unit| unit.adapter.as_str() == "go")
        .collect::<Vec<_>>();
    if units.is_empty()
        || units
            .iter()
            .any(|unit| unit.kind != AnalysisUnitKind::GoModule)
    {
        return false;
    }
    // A module request cannot represent a loose package outside every go.mod.
    // Retain the legacy adapter's diagnostics/coverage for such repositories.
    plan.units
        .iter()
        .filter(|unit| unit.kind == AnalysisUnitKind::GoPackage)
        .all(|package| {
            units.iter().any(|module| {
                module.unit_root == "."
                    || package.unit_root == module.unit_root
                    || package
                        .unit_root
                        .strip_prefix(&module.unit_root)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        })
}

pub(crate) fn validate_work_inputs(
    context: &AnalysisExecutionContext<'_>,
    item: &AnalysisWorkItem,
    store_path: Option<&Path>,
    profile_plan_id: &str,
    input_proof: Option<&AnalysisInputProof>,
    validation: AnalysisInputValidation,
) -> bool {
    validate_work_inputs_with_execution_digest(
        context,
        item,
        store_path,
        profile_plan_id,
        input_proof,
        validation,
        None,
    )
}

fn validate_work_inputs_with_execution_digest(
    context: &AnalysisExecutionContext<'_>,
    item: &AnalysisWorkItem,
    store_path: Option<&Path>,
    profile_plan_id: &str,
    input_proof: Option<&AnalysisInputProof>,
    validation: AnalysisInputValidation,
    forced_execution_digest: Option<&str>,
) -> bool {
    let Some(key) = item.checkpoint_key.as_ref() else {
        return false;
    };
    // Reuse trusts the probe outputs this scan recorded for unchanged tool
    // artifacts. A checkpoint write re-runs the probes: the key it commits
    // must describe the toolchain that produced the output, and a tool can
    // select another toolchain without changing its own artifact.
    let check = match validation {
        AnalysisInputValidation::Reuse => ToolOutputCheck::Memoized,
        AnalysisInputValidation::CheckpointWrite => ToolOutputCheck::Rerun,
    };
    let execution_digest = forced_execution_digest
        .map(str::to_owned)
        .or_else(|| execution_digest_checked(context, &item.spec, profile_plan_id, check));
    if execution_digest.as_deref() != Some(&key.execution_digest) {
        return false;
    }
    if item
        .request
        .as_ref()
        .is_some_and(|request| request["contract_version"] == SOURCE_BATCH_CONTRACT)
    {
        // The schedule already derived this unit key from the current plan.
        // Reuse the shared content witness rather than reparsing every manifest
        // once per chunk. A fresh write/publication check still catches edits
        // during execution, while keys remain selective across separate scans.
        // A key binding the worker's reads holds the witness-neutral digest
        // the schedule derived next to the request's context fingerprint.
        let go_modules = item.key_parts.get(GO_MODULES_PART).map(String::as_str);
        let request_matches = item.read_witness.is_some()
            || item
                .request
                .as_ref()
                .and_then(|request| request["context_fingerprint"].as_str())
                .is_some_and(|context| bind_go_modules(context, go_modules) == key.input_digest);
        return request_matches
            && input_proof.is_some_and(|proof| {
                proof.matches(context.root, store_path, validation)
                    && go_modules
                        .is_none_or(|modules| proof.matches_go_modules(modules, validation))
            });
    }
    if item.spec.adapter == AdapterKind::Go
        && item
            .request
            .as_ref()
            .and_then(|request| request["stage"].as_str())
            == Some("syntax")
    {
        let Some(input_proof) = input_proof else {
            return false;
        };
        if !input_proof.matches(context.root, store_path, validation) {
            return false;
        }
        let Some(unit_id) = item
            .request
            .as_ref()
            .and_then(|request| request["unit_id"].as_str())
        else {
            return false;
        };
        return plan_analysis_units(context.root, context.config, store_path).is_ok_and(|plan| {
            plan.unit(unit_id).is_some_and(|unit| {
                go_syntax_checkpoint_input_digest(
                    input_proof.expected_content_digest(),
                    &unit.input_fingerprint,
                ) == key.input_digest
            })
        });
    }
    if is_rust_input_digest(&key.input_digest) {
        // While the repository is still the one of the preflight, its files
        // need not be read again.
        let known = input_proof.and_then(|proof| {
            let inventory = proof.preflight_witness.as_ref()?;
            proof
                .matches(context.root, store_path, validation)
                .then_some(inventory)
        });
        let observed = current_rust_input_digest(context.root, store_path, known);
        return observed.as_ref() == Some(&key.input_digest);
    }
    matches!(
        prepare_scan_cache_with(
            context.tool_fingerprints,
            check,
            context.root,
            context.config,
            &[(item.spec.adapter, item.spec.clone())],
            store_path,
            profile_plan_id,
            None,
            false,
        )
        .0,
        ScanCachePreparation::Ready(observed)
            if observed
                .semantic
                .as_ref()
                .is_some_and(|cache| cache.key == key.input_digest)
    )
}

fn execution_digest(
    context: &AnalysisExecutionContext<'_>,
    spec: &WorkerSpec,
    profile_plan_id: &str,
) -> Option<String> {
    execution_digest_checked(context, spec, profile_plan_id, ToolOutputCheck::Memoized)
}

/// The execution digest from the scan's memoized worker artifact and
/// toolchain identities. Every call re-stats the artifacts; a changed stamp
/// re-reads the artifact in full, so a replacement changes the digest.
fn execution_digest_checked(
    context: &AnalysisExecutionContext<'_>,
    spec: &WorkerSpec,
    profile_plan_id: &str,
    check: ToolOutputCheck,
) -> Option<String> {
    let workers = [(spec.adapter, spec.clone())];
    let memo = context.tool_fingerprints;
    let adapter = fingerprint_adapters_with(memo, &workers).ok()?;
    let toolchain = fingerprint_toolchains_with(memo, context.root, &workers, check).ok()?;
    execution_digest_from_identities(context, spec, profile_plan_id, &adapter, &toolchain)
}

fn execution_digest_from_identities(
    context: &AnalysisExecutionContext<'_>,
    spec: &WorkerSpec,
    profile_plan_id: &str,
    adapter_identity: &str,
    toolchain_identity: &str,
) -> Option<String> {
    let bytes = serde_json::to_vec(&json!({"contract":"depgraph-analysis-execution-v1",
        "adapter":adapter_identity,"toolchain":toolchain_identity,"config":context.config,"profile_plan_id":profile_plan_id,
        "program":spec.program,"arguments":spec.leading_args})).ok()?;
    Some(format!("{:x}", Sha256::digest(bytes)))
}

/// Advertised by a Web worker that reports the lockfile facts its semantic
/// stage read and answers lockfile projection queries.
pub(crate) const LOCKFILE_WITNESS_CAPABILITY: &str = "analysis-lockfile-witness-v1";

fn root_digest(root: &Path) -> String {
    format!("{:x}", Sha256::digest(root.as_os_str().as_encoded_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_split::ANALYSIS_LOADER_SCOPE_CAPABILITY;
    use crate::cache::{
        ToolFingerprintMemo, fingerprint_adapters, fingerprint_toolchains, prepare_scan_cache,
    };
    use serde_json::Value;

    #[test]
    fn web_semantic_first_batch_owns_static_route_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"router-fixture","dependencies":{"@tanstack/react-router":"1.0.0"}}"#,
        )?;
        std::fs::write(
            root.join("vite.config.ts"),
            "export default { virtualRouteConfig: { type: 'root' } };\n",
        )?;
        std::fs::write(root.join("tsconfig.json"), "{}")?;
        for name in ["a.ts", "b.ts", "c.ts"] {
            std::fs::write(root.join(name), "export const value = 1;\n")?;
        }
        let mut config = crate::Config::default();
        config.scan.max_unit_source_files = 1;
        let plan = plan_analysis_units(root, &config, None)?;
        let unit = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.adapter == AnalysisAdapter::Web)
            .unwrap();
        let syntax = source_batch_requests(root, &config, &plan, unit, "syntax", None)?;
        let semantic = source_batch_requests(root, &config, &plan, unit, "semantic", None)?;
        assert!(
            syntax[0]["auxiliary_paths"]
                .as_array()
                .unwrap()
                .contains(&json!("vite.config.ts"))
        );
        assert!(semantic.len() > 1, "fixture must exercise sibling batches");
        assert_eq!(semantic[0]["auxiliary_paths"], json!(["vite.config.ts"]));
        assert!(
            semantic
                .iter()
                .skip(1)
                .all(|request| request["auxiliary_paths"] == json!([]))
        );
        assert!(semantic.iter().all(|request| {
            !request["source_paths"]
                .as_array()
                .unwrap()
                .contains(&json!("vite.config.ts"))
        }));
        // Only batches that compiled the same project can be joined.
        assert!(syntax.iter().chain(&semantic).all(|request| {
            request["context_paths"] == json!(["a.ts", "b.ts", "c.ts", "vite.config.ts"])
        }));
        Ok(())
    }

    #[test]
    fn every_web_metadata_file_is_assigned_to_exactly_one_unit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for (path, contents) in [
            (
                "package.json",
                r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
            ),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            (
                "tsconfig.base.json",
                r#"{"extends":"./config/tsconfig.strict"}"#,
            ),
            ("config/tsconfig.strict.json", "{ unreadable"),
            ("packages/a/package.json", r#"{"name":"a"}"#),
            (
                "packages/a/tsconfig.json",
                r#"{"extends":"../../tsconfig.base.json"}"#,
            ),
            ("packages/a/next.config.mjs", "export default {};\n"),
            ("packages/a/src/index.ts", "export const a = 1;\n"),
            ("packages/b/package.json", r#"{"name":"b"}"#),
            (
                "packages/b/tsconfig.json",
                r#"{"extends":"../../tsconfig.base.json"}"#,
            ),
            ("packages/b/astro.config.ts", "export default {};\n"),
            ("packages/b/vite.config.mts", "export default {};\n"),
            ("packages/b/tsr.config.json", "{}"),
            ("packages/b/src/index.ts", "export const b = 1;\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap())?;
            std::fs::write(path, contents)?;
        }
        let config = crate::Config::default();
        let plan = plan_analysis_units(root, &config, None)?;
        let assigned = |stage: &str| -> Result<Vec<(String, String)>> {
            let mut assigned = Vec::new();
            for unit in plan.executable_units() {
                for request in source_batch_requests(root, &config, &plan, unit, stage, None)? {
                    for path in request["auxiliary_paths"].as_array().unwrap() {
                        let path = path.as_str().unwrap();
                        assigned.push((path.to_owned(), unit.unit_root.clone()));
                    }
                }
            }
            assigned.sort();
            Ok(assigned)
        };
        let syntax = assigned("syntax")?;
        let owner_of = |path: &str| {
            syntax
                .iter()
                .filter(|(assigned, _)| assigned == path)
                .map(|(_, unit_root)| unit_root.as_str())
                .collect::<Vec<_>>()
        };
        for (path, owner) in [
            ("packages/a/next.config.mjs", "packages/a"),
            ("packages/a/tsconfig.json", "packages/a"),
            ("packages/b/astro.config.ts", "packages/b"),
            ("packages/b/vite.config.mts", "packages/b"),
            ("packages/b/tsr.config.json", "packages/b"),
            ("packages/b/tsconfig.json", "packages/b"),
        ] {
            assert_eq!(owner_of(path), [owner], "{path}");
        }
        for path in [
            "config/tsconfig.strict.json",
            "pnpm-lock.yaml",
            "tsconfig.base.json",
        ] {
            assert_eq!(owner_of(path).len(), 1, "{path}: {syntax:?}");
        }
        assert_eq!(
            assigned("semantic")?,
            [(
                "packages/b/vite.config.mts".to_owned(),
                "packages/b".to_owned()
            )]
        );
        Ok(())
    }

    #[test]
    fn source_batches_partition_syntax_and_keep_go_semantics_in_one_context() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["a", "b"] {
            std::fs::create_dir(root.join(name))?;
            std::fs::write(
                root.join(format!("{name}/go.mod")),
                format!("module example.test/{name}\n\ngo 1.26\n"),
            )?;
            for index in 0..3 {
                std::fs::write(
                    root.join(format!("{name}/file{index}.go")),
                    format!("package {name}\nconst Value{index} = {index}\n"),
                )?;
            }
        }
        std::fs::write(root.join("go.work"), "go 1.26\nuse (\n ./a\n ./b\n)\n")?;
        std::fs::write(root.join("a/native.s"), ".text\n")?;
        std::fs::write(root.join("a/embedded.txt"), "one\n")?;
        let mut config = crate::Config::default();
        config.scan.max_unit_source_files = 2;
        let plan = plan_analysis_units(root, &config, None)?;
        let units = plan
            .executable_units()
            .into_iter()
            .filter(|unit| unit.adapter.as_str() == "go")
            .collect::<Vec<_>>();
        let unit = *units.iter().find(|unit| unit.unit_root == "a").unwrap();
        let syntax = source_batch_requests(root, &config, &plan, unit, "syntax", None)?;
        assert_eq!(syntax.len(), 2);
        let owned = syntax
            .iter()
            .flat_map(|request| {
                request["source_paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            owned,
            unit.source_paths
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        assert_eq!(syntax[0]["chunk_count"], 2);
        assert_eq!(syntax[1]["chunk_index"], 1);
        assert_eq!(syntax[1]["auxiliary_paths"], json!([]));
        assert!(
            syntax[0]["auxiliary_paths"]
                .as_array()
                .unwrap()
                .contains(&json!("a/native.s"))
        );
        let semantic = source_batch_requests(root, &config, &plan, unit, "semantic", None)?;
        assert_eq!(semantic.len(), 1);
        assert_eq!(semantic[0]["source_paths"], json!(unit.source_paths));
        assert_eq!(semantic[0]["auxiliary_paths"], json!([]));
        let typed = source_batch_requests(root, &config, &plan, unit, "typed", None)?;
        assert_eq!(typed.len(), 1);
        assert_eq!(typed[0]["source_paths"], semantic[0]["source_paths"]);
        assert_eq!(
            typed[0]["context_fingerprint"],
            semantic[0]["context_fingerprint"]
        );
        assert_eq!(typed[0]["auxiliary_paths"], json!([]));
        assert_ne!(typed[0]["chunk_id"], semantic[0]["chunk_id"]);
        let work_owners = units
            .iter()
            .map(|unit| source_batch_requests(root, &config, &plan, unit, "syntax", None))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .flat_map(|request| {
                request["auxiliary_paths"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter(|path| path == "go.work")
            .count();
        assert_eq!(work_owners, 0);

        let before = syntax[0]["context_fingerprint"].clone();
        std::fs::write(root.join("b/file0.go"), "package b\nconst Value0 = 999\n")?;
        let changed_plan = plan_analysis_units(root, &config, None)?;
        let unchanged_unit = changed_plan.unit(&unit.id).unwrap();
        let after =
            source_batch_requests(root, &config, &changed_plan, unchanged_unit, "syntax", None)?;
        assert_eq!(before, after[0]["context_fingerprint"]);
        let after_semantic = source_batch_requests(
            root,
            &config,
            &changed_plan,
            unchanged_unit,
            "semantic",
            None,
        )?;
        assert_eq!(
            semantic[0]["context_fingerprint"],
            after_semantic[0]["context_fingerprint"]
        );
        std::fs::write(root.join("a/embedded.txt"), "changed embedded input\n")?;
        let after_asset =
            source_batch_requests(root, &config, &changed_plan, unchanged_unit, "syntax", None)?;
        assert_ne!(before, after_asset[0]["context_fingerprint"]);
        Ok(())
    }

    #[test]
    fn semantic_context_tracks_local_dependencies_and_rejects_unproved_remote_inputs() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["app", "shared", "unrelated"] {
            std::fs::create_dir(root.join(name))?;
            std::fs::write(
                root.join(format!("{name}/go.mod")),
                format!("module example.test/{name}\n\ngo 1.26\n"),
            )?;
            std::fs::write(
                root.join(format!("{name}/file.go")),
                format!("package {name}\nconst Value = 1\n"),
            )?;
        }
        std::fs::create_dir(root.join("frontend"))?;
        std::fs::write(root.join("frontend/shared.ts"), "export const value = 1;\n")?;
        std::fs::write(
            root.join("app/go.mod"),
            "module example.test/app\n\ngo 1.26\nrequire example.test/shared v0.0.0\nreplace example.test/shared => ../shared\n",
        )?;
        let config = crate::Config::default();
        let context = || -> Result<SourceBatchContext> {
            let plan = plan_analysis_units(root, &config, None)?;
            let unit = plan
                .executable_units()
                .into_iter()
                .find(|unit| unit.unit_root == "app")
                .unwrap();
            let inventory = build_repository_file_inventory(root)?;
            prepare_source_batch_context(root, &plan, unit, &inventory.paths, None)
        };
        let before = context()?;
        assert!(before.semantic_reusable, "local dependency is proved");
        let plan = plan_analysis_units(root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.unit_root == "app")
            .unwrap();
        let syntax = source_batch_requests(root, &config, &plan, app, "syntax", None)?;
        assert_eq!(
            syntax[0]["context_paths"],
            json!(["app/file.go", "shared/file.go"])
        );
        let typed = source_batch_requests(root, &config, &plan, app, "typed", None)?;
        assert_eq!(typed[0]["context_paths"], typed[0]["source_paths"]);
        let semantic = source_batch_requests(root, &config, &plan, app, "semantic", None)?;
        assert_eq!(
            semantic[0]["context_paths"],
            json!(["app/file.go", "shared/file.go"])
        );
        let before_frontend_edit = before.context_fingerprint.clone();
        std::fs::write(root.join("frontend/shared.ts"), "export const value = 2;\n")?;
        assert_eq!(before_frontend_edit, context()?.context_fingerprint);
        std::fs::write(
            root.join("unrelated/file.go"),
            "package unrelated\nconst Value = 2\n",
        )?;
        assert_eq!(before.context_fingerprint, context()?.context_fingerprint);
        std::fs::write(
            root.join("shared/file.go"),
            "package shared\nconst Value = 2\n",
        )?;
        assert_ne!(before.context_fingerprint, context()?.context_fingerprint);
        std::fs::write(
            root.join("app/go.mod"),
            "module example.test/app\n\ngo 1.26\nrequire example.test/remote v1.0.0\n",
        )?;
        std::fs::write(
            root.join("app/go.sum"),
            "example.test/remote v1.0.0 h1:checksum-is-not-content-proof\n",
        )?;
        assert!(!context()?.semantic_reusable);
        Ok(())
    }

    fn go_context(
        root: &Path,
        unit: &str,
        module_cache: Option<&Path>,
    ) -> Result<SourceBatchContext> {
        let plan = plan_analysis_units(root, &crate::Config::default(), None)?;
        let unit = plan
            .executable_units()
            .into_iter()
            .find(|candidate| candidate.unit_root == unit)
            .unwrap();
        let inventory = build_repository_file_inventory(root)?.paths;
        let mut files = BatchFileDigestCache::new(root, None, None)?;
        files.module_cache = module_cache.map(GoModuleCache::at);
        let owners = UnitOwnerIndex::new(&plan, unit.adapter);
        prepare_source_batch_context_indexed(
            root,
            &plan,
            unit,
            &inventory,
            &owners,
            &mut files,
            Vec::new(),
        )
    }

    /// A module `example.test/<name>` that imports and requires `dependency`,
    /// with the checksums of the one that tests install.
    fn write_go_module(root: &Path, name: &str, dependency: &str) -> Result<()> {
        let directory = root.join(name);
        std::fs::create_dir_all(&directory)?;
        std::fs::write(
            directory.join("go.mod"),
            format!("module example.test/{name}\n\ngo 1.26\nrequire {dependency} v1.0.0\n"),
        )?;
        std::fs::write(
            directory.join("file.go"),
            format!("package {name}\n\nimport _ \"{dependency}\"\n"),
        )?;
        std::fs::write(
            directory.join("go.sum"),
            crate::go_module_cache::tests::go_sum(),
        )?;
        Ok(())
    }

    #[test]
    fn cached_modules_prove_a_unit_beside_one_that_nothing_proves() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cache = tempfile::tempdir()?;
        let root = temp.path();
        write_go_module(root, "app", "example.test/Dep")?;
        write_go_module(root, "other", "example.test/missing")?;

        let unread = go_context(root, "app", None)?;
        assert!(!unread.semantic_reusable);
        let absent = go_context(root, "app", Some(cache.path()))?;
        assert!(!absent.semantic_reusable);
        let source = crate::go_module_cache::tests::install_module(cache.path());
        let proved = go_context(root, "app", Some(cache.path()))?;
        assert!(proved.semantic_reusable);
        assert!(proved.go_modules.is_some());
        // Requests, syntax keys and output hold the context, not the proof.
        for other in [&unread, &absent] {
            assert_eq!(other.go_modules, None);
            assert_eq!(other.context_fingerprint, proved.context_fingerprint);
        }
        assert!(!go_context(root, "app", None)?.semantic_reusable);
        assert!(!go_context(root, "other", Some(cache.path()))?.semantic_reusable);

        // The worker loads with `-mod=readonly`, which leaves `vendor` out.
        std::fs::create_dir_all(root.join("app/vendor"))?;
        std::fs::write(
            root.join("app/vendor/modules.txt"),
            "# example.test/Dep v1.0.0\n## explicit\nexample.test/Dep\n",
        )?;
        assert!(
            go_context(root, "app", Some(cache.path()))?
                .go_modules
                .is_some()
        );

        std::fs::write(source.join("dep.go"), "package dep // edited\n")?;
        assert!(!go_context(root, "app", Some(cache.path()))?.semantic_reusable);
        Ok(())
    }

    /// In a workspace Go also loads modules without a checksum of their source.
    #[test]
    fn cached_modules_prove_nothing_beside_a_go_workspace() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cache = tempfile::tempdir()?;
        let root = temp.path();
        crate::go_module_cache::tests::install_module(cache.path());
        write_go_module(root, "member", "example.test/Dep")?;
        let context = || go_context(root, "member", Some(cache.path()));
        assert!(context()?.go_modules.is_some());
        // The worker reads the file even if the inventory leaves it out.
        for ignored in ["", "go.work\n"] {
            std::fs::write(root.join(".gitignore"), ignored)?;
            std::fs::write(root.join("go.work"), "go 1.26\n\nuse \"./member\"\n")?;
            let beside = context()?;
            assert_eq!(beside.go_modules, None, "{ignored:?}");
            assert!(!beside.semantic_reusable, "{ignored:?}");
            std::fs::remove_file(root.join("go.work"))?;
            assert!(context()?.go_modules.is_some(), "{ignored:?}");
        }
        Ok(())
    }

    #[test]
    fn a_module_that_changes_after_the_plan_stops_reuse_and_storing() -> Result<()> {
        use AnalysisInputValidation::{CheckpointWrite, Reuse};
        let cache = tempfile::tempdir()?;
        let source = crate::go_module_cache::tests::install_module(cache.path());
        let listed = crate::go_module_cache::tests::listed();
        let proof = || {
            let mut modules = GoModuleCache::at(cache.path());
            modules.states(&listed);
            modules.note_witness("modules", &listed);
            let proof = AnalysisInputProof::new(String::new());
            proof.module_cache.get_or_init(|| modules);
            proof
        };
        let [reused, stored] = [proof(), proof()];
        // The next result to store is checked however late the last check was.
        assert!(stored.matches_go_modules("modules", Reuse));
        assert!(stored.matches_go_modules("modules", CheckpointWrite));
        std::fs::write(source.join("dep.go"), "package dep // edited\n")?;
        assert!(!stored.matches_go_modules("modules", CheckpointWrite));
        assert!(!reused.matches_go_modules("modules", Reuse));
        Ok(())
    }

    #[test]
    fn a_module_that_changes_after_a_result_was_reused_is_noticed() -> Result<()> {
        use AnalysisInputValidation::Reuse;
        let cache = tempfile::tempdir()?;
        let source = crate::go_module_cache::tests::install_module(cache.path());
        let listed = crate::go_module_cache::tests::listed();
        let mut modules = GoModuleCache::at(cache.path());
        modules.states(&listed);
        modules.note_witness("modules", &listed);
        let proof = AnalysisInputProof::new(String::new());
        assert!(proof.reused_go_modules_still_match());
        proof.module_cache.get_or_init(|| modules);
        assert!(proof.matches_go_modules("modules", Reuse));
        assert!(proof.reused_go_modules_still_match());
        std::fs::write(source.join("dep.go"), "package dep // edited\n")?;
        // The next reuse may share the check of the first. The scan is not
        // published with either.
        let _ = proof.matches_go_modules("modules", Reuse);
        assert!(!proof.reused_go_modules_still_match());
        Ok(())
    }

    #[test]
    fn a_key_with_go_modules_differs_from_one_without_them() {
        assert_eq!(bind_go_modules("context", None), "context");
        let bound = bind_go_modules("context", Some("a"));
        for other in [
            "context".to_owned(),
            bind_go_modules("context", Some("b")),
            bind_go_modules("other", Some("a")),
            bind_shared_metadata("context", Some("a")),
        ] {
            assert_ne!(bound, other);
        }
    }

    /// Issue #538: without a root go.work or a local replace, a sibling module
    /// with a matching module path is outside the Go worker's local closure.
    /// Its sources must not be sent as context paths, or the worker rejects
    /// the request.
    #[test]
    fn go_context_excludes_sibling_modules_without_root_go_work_or_replace() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["app", "shared", "nested"] {
            std::fs::create_dir(root.join(name))?;
        }
        std::fs::write(
            root.join("app/go.mod"),
            "module example.test/app\n\ngo 1.26\nrequire example.test/shared v0.0.0\n",
        )?;
        std::fs::write(
            root.join("app/file.go"),
            "package app\n\nimport _ \"example.test/shared\"\n",
        )?;
        std::fs::write(
            root.join("shared/go.mod"),
            "module example.test/shared\n\ngo 1.26\n",
        )?;
        std::fs::write(root.join("shared/file.go"), "package shared\n")?;
        // Only a go.work at the scan root is active.
        std::fs::write(
            root.join("nested/go.work"),
            "go 1.26\n\nuse (\n ../app\n ../shared\n)\n",
        )?;

        let config = crate::Config::default();
        let plan = plan_analysis_units(root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.unit_root == "app")
            .expect("app module");
        for phase in ["syntax", "typed", "semantic"] {
            let requests = source_batch_requests(root, &config, &plan, app, phase, None)?;
            assert_eq!(requests.len(), 1, "{phase}");
            assert_eq!(
                requests[0]["context_paths"],
                json!(["app/file.go"]),
                "{phase}"
            );
        }
        Ok(())
    }

    #[test]
    fn first_syntax_batch_of_a_web_unit_owns_its_styles() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for (path, text) in [
            ("package.json", r#"{"name":"root","workspaces":["app"]}"#),
            ("app/package.json", r#"{"name":"app"}"#),
            ("app/a.ts", "import './a.css';"),
            ("app/b.ts", "export const b = 1;"),
            ("app/a.css", "@import './b.css';"),
            ("app/.css", "@import './b.css';"),
            ("app/notes.txt", "note"),
            ("outside.scss", "@use './b';"),
        ] {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("parent"))?;
            std::fs::write(file, text)?;
        }
        let mut config = crate::Config::default();
        config.scan.max_unit_source_files = 1;
        let plan = plan_analysis_units(root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.unit_root == "app")
            .expect("app package");
        let styles = |stage| -> Result<Vec<Vec<String>>> {
            Ok(
                source_batch_requests(root, &config, &plan, app, stage, None)?
                    .iter()
                    .map(|request| {
                        let paths = request["auxiliary_paths"].as_array().expect("paths");
                        paths
                            .iter()
                            .filter_map(Value::as_str)
                            .filter(|path| !path.ends_with(".json"))
                            .map(str::to_owned)
                            .collect()
                    })
                    .collect(),
            )
        };
        assert_eq!(
            styles("syntax")?,
            [vec!["app/a.css".to_owned()], Vec::new()]
        );
        assert_eq!(styles("semantic")?, [Vec::<String>::new(), Vec::new()]);
        Ok(())
    }

    #[test]
    fn the_first_semantic_batch_with_an_astro_page_owns_the_images_of_its_unit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for (path, text) in [
            (
                "package.json",
                r#"{"name":"root","workspaces":["app","lib"]}"#,
            ),
            ("app/package.json", r#"{"name":"app"}"#),
            ("app/src/components/pages/Hero.astro", "<p />"),
            ("app/src/pages/.drafts/new.astro", "<p />"),
            (
                "app/src/pages/index.astro",
                "---\nimport Logo from '../../logo.svg';\n---\n<Logo />",
            ),
            ("app/other.ts", "export const other = 1;"),
            ("app/logo.svg", "<svg />"),
            ("lib/package.json", r#"{"name":"lib"}"#),
            ("lib/index.ts", "export const lib = 1;"),
            ("lib/icon.svg", "<svg />"),
        ] {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("parent"))?;
            std::fs::write(file, text)?;
        }
        let mut config = crate::Config::default();
        config.scan.max_unit_source_files = 1;
        let plan = plan_analysis_units(root, &config, None)?;
        let images = |unit_root: &str, stage| -> Result<Vec<Vec<String>>> {
            let unit = plan
                .executable_units()
                .into_iter()
                .find(|unit| unit.unit_root == unit_root)
                .expect("package");
            Ok(
                source_batch_requests(root, &config, &plan, unit, stage, None)?
                    .iter()
                    .map(|request| {
                        let paths = request["auxiliary_paths"].as_array().expect("paths");
                        paths
                            .iter()
                            .filter_map(Value::as_str)
                            .filter(|path| path.ends_with(".svg"))
                            .map(str::to_owned)
                            .collect()
                    })
                    .collect(),
            )
        };
        let none = Vec::<String>::new;
        assert_eq!(images("app", "syntax")?, [none(), none(), none(), none()]);
        assert_eq!(
            images("app", "semantic")?,
            [none(), none(), none(), vec!["app/logo.svg".to_owned()]]
        );
        assert_eq!(images("lib", "semantic")?, [none()]);
        Ok(())
    }

    #[test]
    fn only_the_names_below_the_pages_directory_hide_an_astro_page() {
        for (path, rank) in [
            (".site/src/pages/index.astro", 0),
            (".site/src/pages/.well-known/x.astro", 0),
            (".site/src/pages/.drafts/x.astro", 2),
            (".site/src/pages/_drafts/x.astro", 2),
            (".site/_app/pages/index.astro", 1),
            ("pages/index.astro", 1),
            (".site/src/Card.astro", 2),
        ] {
            assert_eq!(astro_page_rank(path, ".site/src/pages"), rank, "{path}");
        }
    }

    #[test]
    fn json_outside_every_web_unit_binds_the_web_context() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for (path, text) in [
            ("package.json", r#"{"name":"root","workspaces":["app"]}"#),
            ("app/package.json", r#"{"name":"app"}"#),
            (
                "app/index.ts",
                "import data from '../shared/data.json'; data.trim();",
            ),
            ("shared/data.json", r#""text""#),
        ] {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("parent"))?;
            std::fs::write(file, text)?;
        }
        let config = crate::Config::default();
        let context = || -> Result<Value> {
            let plan = plan_analysis_units(root, &config, None)?;
            let app = plan
                .executable_units()
                .into_iter()
                .find(|unit| unit.unit_root == "app")
                .expect("app package");
            let requests = source_batch_requests(root, &config, &plan, app, "semantic", None)?;
            assert_eq!(requests.len(), 1);
            Ok(requests[0]["context_fingerprint"].clone())
        };
        let before = context()?;
        assert_eq!(before, context()?);
        std::fs::write(root.join("shared/data.json"), "1")?;
        assert_ne!(before, context()?);
        Ok(())
    }

    #[test]
    fn content_outside_the_unit_binds_the_context_of_an_astro_content_config() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let write = |path: &str, text: &str| -> Result<()> {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("parent"))?;
            Ok(std::fs::write(file, text)?)
        };
        write("site/package.json", r#"{"name":"site"}"#)?;
        write(
            "site/src/content.config.ts",
            "export const collections = {};",
        )?;
        write("other/package.json", r#"{"name":"other"}"#)?;
        write("other/index.ts", "export const other = 1;")?;
        let config = crate::Config::default();
        let context = |unit_root: &str| -> Result<Value> {
            let plan = plan_analysis_units(root, &config, None)?;
            let unit = plan
                .executable_units()
                .into_iter()
                .find(|unit| unit.unit_root == unit_root)
                .expect("package");
            let requests = source_batch_requests(root, &config, &plan, unit, "semantic", None)?;
            Ok(requests[0]["context_fingerprint"].clone())
        };
        let before = (context("site")?, context("other")?);
        write("posts/new.md", "new")?;
        let added = (context("site")?, context("other")?);
        assert_ne!(before.0, added.0);
        assert_eq!(before.1, added.1);
        write("posts/new.md", "changed")?;
        assert_eq!(added.0, context("site")?);
        Ok(())
    }

    #[test]
    fn unknown_go_dependencies_keep_worker_context_local_but_fingerprint_conservative() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["app", "shared-a", "shared-b", "unrelated"] {
            std::fs::create_dir(root.join(name))?;
            std::fs::write(
                root.join(format!("{name}/go.mod")),
                format!(
                    "module {}\n\ngo 1.26\n",
                    if name.starts_with("shared-") {
                        "example.test/shared"
                    } else {
                        name
                    }
                ),
            )?;
            std::fs::write(
                root.join(format!("{name}/file.go")),
                format!(
                    "package {}\nconst Value = 1\n",
                    if name.starts_with("shared-") {
                        "shared"
                    } else {
                        name
                    }
                ),
            )?;
        }
        std::fs::write(
            root.join("app/file.go"),
            "package app\n\nimport _ \"example.test/shared\"\n",
        )?;
        // The duplicate module path is only a local ambiguity when the
        // siblings are in the active go.work; without it the Go command would
        // fetch example.test/shared from the module proxy instead.
        std::fs::write(
            root.join("go.work"),
            "go 1.26\n\nuse (\n ./app\n ./shared-a\n ./shared-b\n)\n",
        )?;

        let config = crate::Config::default();
        let plan = plan_analysis_units(root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.unit_root == "app")
            .expect("app module");
        assert!(app.unknown_dependencies);

        let syntax = source_batch_requests(root, &config, &plan, app, "syntax", None)?;
        assert_eq!(syntax.len(), 1);
        assert_eq!(syntax[0]["context_paths"], json!(["app/file.go"]));
        let before = syntax[0]["context_fingerprint"].clone();

        std::fs::write(
            root.join("unrelated/file.go"),
            "package unrelated\nconst Value = 2\n",
        )?;
        let changed_plan = plan_analysis_units(root, &config, None)?;
        let changed_app = changed_plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.unit_root == "app")
            .expect("app module after edit");
        let changed =
            source_batch_requests(root, &config, &changed_plan, changed_app, "syntax", None)?;
        assert_eq!(changed[0]["context_paths"], json!(["app/file.go"]));
        assert_ne!(before, changed[0]["context_fingerprint"]);
        Ok(())
    }

    #[test]
    fn loader_scope_binding_is_attached_only_after_negotiation_and_keeps_requests_stable()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        for name in ["app", "shared"] {
            std::fs::create_dir(root.join(name))?;
            std::fs::write(
                root.join(format!("{name}/go.mod")),
                format!("module example.test/{name}\n\ngo 1.26\n"),
            )?;
            for index in 0..3 {
                std::fs::write(
                    root.join(format!("{name}/file{index}.go")),
                    format!("package {name}\nconst Value{index} = {index}\n"),
                )?;
            }
        }
        // A nested package: its directory sorts after `file*.go` as a package
        // root but before them as a path, which is the order workers check.
        std::fs::create_dir(root.join("app/zed"))?;
        std::fs::write(
            root.join("app/zed/zed.go"),
            "package zed\nconst Value = 1\n",
        )?;
        std::fs::write(
            root.join("app/go.mod"),
            "module example.test/app\n\ngo 1.26\nrequire example.test/shared v0.0.0\nreplace example.test/shared => ../shared\n",
        )?;
        // One owned source above the default 8 MiB unit byte budget. A worker
        // that negotiated loader scope is partitioned against that budget; a
        // worker that did not must receive exactly the file-count chunks it
        // received before the split plan existed.
        let mut config = crate::Config::default();
        config.scan.max_unit_source_files = 2;
        std::fs::write(
            root.join("app/blob.go"),
            format!(
                "package app\n\nconst Blob = \"{}\"\n",
                "x".repeat(config.scan.max_unit_source_bytes as usize)
            ),
        )?;
        let plan = plan_analysis_units(root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.unit_root == "app")
            .expect("app module");
        assert_eq!(app.source_paths.len(), 5);
        let capabilities = |loader_scope: bool| {
            let mut capabilities = vec![
                "analysis-unit-v1".to_owned(),
                "analysis-source-batch-v1".to_owned(),
                "analysis-unit-typed-v1".to_owned(),
            ];
            if loader_scope {
                capabilities.push(ANALYSIS_LOADER_SCOPE_CAPABILITY.to_owned());
            }
            capabilities
        };
        let boundary_for = |loader_scope: bool| {
            AnalysisAdapterBoundary::for_capabilities(
                AnalysisAdapter::Go,
                &capabilities(loader_scope),
            )
            .expect("source-batch Go worker has a boundary")
        };
        let legacy_boundary = boundary_for(false);
        let negotiated_boundary = boundary_for(true);
        assert!(!legacy_boundary.loader_scope);
        assert!(negotiated_boundary.loader_scope);
        assert_eq!(legacy_boundary.id, negotiated_boundary.id);
        let (legacy_plan, contexts) =
            split_plan_for_boundaries(root, &config, &plan, None, vec![legacy_boundary.clone()])?;
        let (negotiated_plan, _) = split_plan_for_boundaries(
            root,
            &config,
            &plan,
            None,
            vec![negotiated_boundary.clone()],
        )?;
        assert_eq!(
            legacy_plan.boundaries.len(),
            1,
            "only the Go adapter is present"
        );
        let (legacy_default, _) = split_plan_for_module_loader_workers(root, &config, &plan, None)?;
        assert_eq!(
            legacy_default.split_plan_id, legacy_plan.split_plan_id,
            "the module-loader defaults describe workers that have not negotiated loader scope"
        );

        // The chunking the scheduler performed before the split plan existed;
        // requests for a worker without loader scope must stay byte-identical
        // to it, so existing checkpoints and worker validation keep working.
        let context = &contexts[&app.id];
        let previous_requests = |stage: AnalysisStage| -> Vec<Value> {
            let stage = stage.as_str();
            let batch_size = if matches!(stage, "typed" | "semantic") {
                app.source_paths.len().max(1)
            } else {
                config.scan.max_unit_source_files.max(1)
            };
            let chunks = app.source_paths.chunks(batch_size).collect::<Vec<_>>();
            let count = chunks.len();
            chunks
                .into_iter()
                .enumerate()
                .map(|(index, paths)| {
                    let chunk_id = depgraph_protocol::stable_id_from_value(
                        "analysis-chunk",
                        &json!({"contract":SOURCE_BATCH_CONTRACT,"unit":app.id,"stage":stage,"paths":paths}),
                    );
                    let context_paths = if stage == "typed" {
                        &app.source_paths
                    } else {
                        &context.source_context_paths
                    };
                    json!({
                        "contract_version":SOURCE_BATCH_CONTRACT,"unit_id":app.id,"adapter":"go",
                        "unit_root":app.unit_root,"source_paths":paths,"context_paths":context_paths,
                        "auxiliary_paths":if index == 0 && stage == "syntax" { context.auxiliary_paths.clone() } else { Vec::new() },
                        "context_fingerprint":context.context_fingerprint,"stage":stage,
                        "chunk_id":chunk_id,"chunk_index":index,"chunk_count":count,
                    })
                })
                .collect()
        };

        for stage in [
            AnalysisStage::Syntax,
            AnalysisStage::Typed,
            AnalysisStage::Semantic,
        ] {
            let legacy = source_batch_requests_for_stage(
                &legacy_plan,
                app,
                stage,
                context,
                legacy_boundary.loader_scope,
            )
            .into_iter()
            .map(|(_, request)| request)
            .collect::<Vec<_>>();
            let previous = previous_requests(stage);
            assert_eq!(
                legacy.len(),
                previous.len(),
                "{stage:?} chunk count is unchanged"
            );
            for (legacy, previous) in legacy.iter().zip(&previous) {
                assert!(legacy.get("split").is_none());
                assert_eq!(
                    serde_json::to_string(legacy)?,
                    serde_json::to_string(previous)?,
                    "{stage:?} request for a worker without loader scope is byte-identical"
                );
            }
            if stage == AnalysisStage::Syntax {
                assert_eq!(legacy.len(), 3, "five files in file-count chunks of two");
                assert_eq!(
                    legacy[0]["source_paths"],
                    json!(["app/blob.go", "app/file0.go"]),
                    "the byte budget does not re-chunk a worker without loader scope"
                );
                let over_budget = legacy_plan
                    .execution_units_for(&app.id, stage)
                    .into_iter()
                    .filter(|unit| unit.estimate.over_budget)
                    .count();
                assert_eq!(over_budget, 1, "the plan still reports the oversized chunk");
            }

            let negotiated = source_batch_requests_for_stage(
                &negotiated_plan,
                app,
                stage,
                context,
                negotiated_boundary.loader_scope,
            );
            for (execution_unit_id, request) in &negotiated {
                assert_eq!(
                    request["split"]["execution_unit_id"].as_str(),
                    Some(execution_unit_id.as_str()),
                    "the scheduler knows which execution unit each request runs"
                );
            }
            let negotiated = negotiated
                .into_iter()
                .map(|(_, request)| request)
                .collect::<Vec<_>>();
            for request in &negotiated {
                let mut stripped = request.clone();
                let split = stripped
                    .as_object_mut()
                    .unwrap()
                    .remove("split")
                    .expect("negotiated request carries the split binding");
                assert_eq!(
                    stripped.as_object().unwrap().keys().collect::<Vec<_>>(),
                    previous[0].as_object().unwrap().keys().collect::<Vec<_>>(),
                    "binding is purely additive"
                );
                assert_eq!(split["contract_version"], "depgraph-analysis-split-plan-v1");
                assert_eq!(split["split_plan_id"], negotiated_plan.split_plan_id);
                let execution_unit = negotiated_plan
                    .execution_unit(split["execution_unit_id"].as_str().unwrap())
                    .expect("binding names an execution unit of the plan");
                assert_eq!(
                    json!(execution_unit.ownership.source_paths),
                    request["source_paths"]
                );
                let loader_paths = split["loader"]["paths"].as_array().unwrap();
                for owned in request["source_paths"].as_array().unwrap() {
                    assert!(loader_paths.contains(owned), "loader covers owned files");
                }
                // The chunk identity is the pre-existing formula, so checkpoint
                // keys of unchanged chunks survive a worker starting to
                // negotiate scope.
                assert_eq!(
                    request["chunk_id"],
                    json!(depgraph_protocol::stable_id_from_value(
                        "analysis-chunk",
                        &json!({
                            "contract": SOURCE_BATCH_CONTRACT,
                            "unit": app.id,
                            "stage": stage.as_str(),
                            "paths": execution_unit.ownership.source_paths,
                        })
                    ))
                );
            }
            let split = &negotiated[0]["split"];
            match stage {
                AnalysisStage::Syntax => {
                    // The oversized file is isolated by the byte budget; the
                    // remaining four files keep the two-file chunks, so the
                    // chunks differ from the legacy ones by content, not count.
                    assert_eq!(negotiated.len(), 3);
                    assert_eq!(negotiated[0]["source_paths"], json!(["app/blob.go"]));
                    assert_eq!(
                        negotiated[1]["source_paths"],
                        json!(["app/file0.go", "app/file1.go"])
                    );
                    assert_eq!(
                        negotiated[2]["source_paths"],
                        json!(["app/file2.go", "app/zed/zed.go"])
                    );
                    assert_ne!(negotiated[0]["chunk_id"], legacy[0]["chunk_id"]);
                    assert_eq!(split["split_kind"], "input_batch");
                    assert_eq!(split["loader"]["kind"], "files");
                    assert_eq!(split["loader"]["input_split"], true);
                    assert_eq!(split["loader"]["reference_depth"], "paths_only");
                    assert!(
                        split["loader"]["reference_paths"]
                            .as_array()
                            .unwrap()
                            .contains(&json!("shared/file0.go"))
                    );
                }
                AnalysisStage::Typed | AnalysisStage::Semantic => {
                    // Output only: the shipped worker still loads the whole
                    // module, and the binding says so instead of implying a
                    // bounded loader.
                    assert_eq!(negotiated.len(), 1);
                    assert_eq!(split["split_kind"], "whole");
                    assert_eq!(split["loader"]["kind"], "module");
                    assert_eq!(split["loader"]["input_split"], false);
                    assert_eq!(split["loader"]["reference_depth"], "bodies");
                    assert_eq!(
                        split["loader"]["paths"],
                        json!(contexts[&app.id].source_context_paths)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn loose_go_sources_keep_repository_fallback() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("loose.go"), "package loose\n")?;
        let config = crate::Config::default();
        assert!(!go_module_scopes_cover_packages(&plan_analysis_units(
            root.path(),
            &config,
            None
        )?));
        std::fs::create_dir(root.path().join("app"))?;
        std::fs::write(
            root.path().join("app/go.mod"),
            "module example.test/app\n\ngo 1.26\n",
        )?;
        std::fs::write(root.path().join("app/main.go"), "package app\n")?;
        assert!(!go_module_scopes_cover_packages(&plan_analysis_units(
            root.path(),
            &config,
            None
        )?));
        std::fs::remove_file(root.path().join("loose.go"))?;
        assert!(go_module_scopes_cover_packages(&plan_analysis_units(
            root.path(),
            &config,
            None
        )?));
        Ok(())
    }

    #[test]
    fn streamed_input_proof_covers_auxiliary_files_and_matches_cache_digest() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(
            root.path().join("go.mod"),
            "module example.test/app\n\ngo 1.26\n",
        )?;
        std::fs::write(root.path().join("main.go"), "package app\n")?;
        std::fs::write(root.path().join("assembly.s"), ".text\n")?;
        std::fs::write(root.path().join("embed.txt"), "embedded\n")?;

        let profile_plan_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let ScanCachePreparation::Ready(cache) = prepare_scan_cache(
            root.path(),
            &crate::Config::default(),
            &[],
            None,
            &profile_plan_id,
        ) else {
            panic!("small fixture should remain eligible for the bounded cache");
        };
        let initial = fingerprint_scan_inputs(root.path(), None)?;
        assert_eq!(cache.syntax.dimensions.get("file_content"), Some(&initial));

        let proof = AnalysisInputProof::new(initial.clone());
        assert!(proof.matches_before_reuse(root.path(), None));
        std::fs::write(root.path().join("assembly.s"), ".text\n.byte 0\n")?;
        assert!(!proof.matches_checkpoint_write(root.path(), None));
        assert!(!AnalysisInputProof::new(initial).matches_before_reuse(root.path(), None));

        let changed = fingerprint_scan_inputs(root.path(), None)?;
        std::fs::write(root.path().join("embed.txt"), "embedded changed\n")?;
        assert_ne!(changed, fingerprint_scan_inputs(root.path(), None)?);
        Ok(())
    }

    #[test]
    fn syntax_checkpoint_digest_binds_repository_content_and_unit_ownership() {
        assert_ne!(
            go_syntax_checkpoint_input_digest("content-a", "unit-a"),
            go_syntax_checkpoint_input_digest("content-b", "unit-a")
        );
        assert_ne!(
            go_syntax_checkpoint_input_digest("content-a", "unit-a"),
            go_syntax_checkpoint_input_digest("content-a", "unit-b")
        );
    }

    #[test]
    fn analysis_unit_execution_digest_rejects_profile_config_artifact_and_toolchain_changes_for_go_and_web()
    -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("repository");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("main.go"), "package fixture\n")?;
        std::fs::write(root.join("main.ts"), "export const fixture = 1;\n")?;
        let input_digest = fingerprint_scan_inputs(&root, None)?;
        let proof = AnalysisInputProof::new(input_digest.clone());
        let profile_plan_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let config = crate::Config::default();
        let cancellation = crate::CancellationToken::new();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "execution-digest-admission",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };

        for adapter in [AdapterKind::Go, AdapterKind::Web] {
            let artifact = fixture.path().join(format!("{}-worker", adapter.name()));
            let artifact_bytes = format!("synthetic {} worker\n", adapter.name());
            std::fs::write(&artifact, &artifact_bytes)?;
            let spec = WorkerSpec {
                adapter,
                program: artifact.clone().into_os_string(),
                leading_args: Vec::new(),
                display: format!("synthetic {} worker", adapter.name()),
                artifact_path: artifact.clone(),
                runtime_requirement: None,
                expected_version: None,
                release_attested: false,
                attested_rust_sysroot: None,
            };
            let unit_id = format!("{}:semantic:chunk", adapter.name());
            let item = AnalysisWorkItem {
                read_witness: None,
                key_parts: BTreeMap::new(),
                unit_id: unit_id.clone(),
                request: Some(json!({
                    "contract_version": SOURCE_BATCH_CONTRACT,
                    "unit_id": unit_id,
                    "adapter": adapter.name(),
                    "unit_root": ".",
                    "source_paths": ["main.go", "main.ts"],
                    "context_paths": ["main.go", "main.ts"],
                    "auxiliary_paths": [],
                    "context_fingerprint": input_digest,
                    "stage": "semantic",
                    "chunk_id": "synthetic-chunk",
                    "chunk_index": 0,
                    "chunk_count": 1,
                })),
                checkpoint_key: None,
                spec: spec.clone(),
            };
            let execution = execution_digest(&context, &spec, &profile_plan_id)
                .expect("Go/Web toolchain identities must be available in the test environment");
            let actual_adapter_identity = fingerprint_adapters(&[(adapter, spec.clone())])
                .expect("synthetic worker artifact must be fingerprintable");
            let actual_toolchain_identity =
                fingerprint_toolchains(&root, &[(adapter, spec.clone())])
                    .expect("Go/Web toolchain must be fingerprintable");
            assert_eq!(
                Some(execution.clone()),
                execution_digest_from_identities(
                    &context,
                    &spec,
                    &profile_plan_id,
                    &actual_adapter_identity,
                    &actual_toolchain_identity,
                )
            );

            let mut item = item;
            item.checkpoint_key = Some(UnitCheckpointKey {
                unit_id: item.unit_id.clone(),
                input_digest: input_digest.clone(),
                execution_digest: execution,
                root_digest: root_digest(&root),
                reference_digest: None,
                lockfile_digest: None,
                declaration_digest: None,
            });
            assert!(validate_work_inputs(
                &context,
                &item,
                None,
                &profile_plan_id,
                Some(&proof),
                AnalysisInputValidation::Reuse,
            ));

            let changed_profile_plan = format!("profile-selection-plan:sha256:{}", "2".repeat(64));
            assert!(!validate_work_inputs(
                &context,
                &item,
                None,
                &changed_profile_plan,
                Some(&proof),
                AnalysisInputValidation::Reuse,
            ));

            let mut changed_config = config.clone();
            changed_config.scan.max_stderr_bytes += 1;
            let changed_context = AnalysisExecutionContext {
                root: context.root,
                scan_id: context.scan_id,
                config: &changed_config,
                cache_mode: context.cache_mode,
                cancellation: context.cancellation,
                tool_fingerprints: context.tool_fingerprints,
            };
            assert!(!validate_work_inputs(
                &changed_context,
                &item,
                None,
                &profile_plan_id,
                Some(&proof),
                AnalysisInputValidation::Reuse,
            ));

            std::fs::write(&artifact, format!("{artifact_bytes}changed\n"))?;
            assert!(!validate_work_inputs(
                &context,
                &item,
                None,
                &profile_plan_id,
                Some(&proof),
                AnalysisInputValidation::Reuse,
            ));
            std::fs::write(&artifact, artifact_bytes)?;

            let changed_toolchain_identity = format!("{actual_toolchain_identity}:changed");
            let changed_execution = execution_digest_from_identities(
                &context,
                &spec,
                &profile_plan_id,
                &actual_adapter_identity,
                &changed_toolchain_identity,
            )
            .expect("execution digest serialization must succeed");
            assert!(!validate_work_inputs_with_execution_digest(
                &context,
                &item,
                None,
                &profile_plan_id,
                Some(&proof),
                AnalysisInputValidation::Reuse,
                Some(&changed_execution),
            ));
        }
        Ok(())
    }

    /// Within one scan the execution digest is computed once: reuse checks
    /// only re-stat the worker and Go artifacts, and checkpoint writes re-run
    /// `go version` without re-hashing. A worker replaced mid-scan is caught
    /// by the next checkpoint write, and another scan recomputes everything.
    #[cfg(unix)]
    #[test]
    fn execution_digest_memo_is_scan_scoped_and_catches_worker_replacement() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("repository");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("main.go"), "package fixture\n")?;
        let input_digest = fingerprint_scan_inputs(&root, None)?;
        let proof = AnalysisInputProof::new(input_digest.clone());
        let profile_plan_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let config = crate::Config::default();
        let cancellation = crate::CancellationToken::new();
        let artifact = fixture.path().join("go-worker");
        std::fs::write(&artifact, "synthetic go worker v1\n")?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: artifact.clone().into_os_string(),
            leading_args: Vec::new(),
            display: "synthetic go worker".to_owned(),
            artifact_path: artifact.clone(),
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let memo = ToolFingerprintMemo::without_racy_window();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "execution-digest-memo",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &memo,
        };
        let execution = execution_digest(&context, &spec, &profile_plan_id)
            .expect("the Go toolchain identity must be available in the test environment");
        // The worker artifact and the Go runtime are each read once.
        assert_eq!((memo.full_reads(), memo.tool_runs()), (2, 1));
        assert_eq!(
            Some(execution.clone()),
            execution_digest_from_identities(
                &context,
                &spec,
                &profile_plan_id,
                &fingerprint_adapters(&[(AdapterKind::Go, spec.clone())])
                    .expect("synthetic worker artifact must be fingerprintable"),
                &fingerprint_toolchains(&root, &[(AdapterKind::Go, spec.clone())])
                    .expect("Go toolchain must be fingerprintable"),
            ),
            "the memoized digest must equal a digest computed without the memo"
        );

        let unit_id = "go:semantic:chunk".to_owned();
        let item = AnalysisWorkItem {
            read_witness: None,
            key_parts: BTreeMap::new(),
            unit_id: unit_id.clone(),
            request: Some(json!({
                "contract_version": SOURCE_BATCH_CONTRACT,
                "unit_id": unit_id,
                "adapter": "go",
                "unit_root": ".",
                "source_paths": ["main.go"],
                "context_paths": ["main.go"],
                "auxiliary_paths": [],
                "context_fingerprint": input_digest,
                "stage": "semantic",
                "chunk_id": "synthetic-chunk",
                "chunk_index": 0,
                "chunk_count": 1,
            })),
            checkpoint_key: Some(UnitCheckpointKey {
                unit_id,
                input_digest,
                execution_digest: execution,
                root_digest: root_digest(&root),
                reference_digest: None,
                lockfile_digest: None,
                declaration_digest: None,
            }),
            spec,
        };
        let validate = |context: &AnalysisExecutionContext<'_>, validation| {
            validate_work_inputs(
                context,
                &item,
                None,
                &profile_plan_id,
                Some(&proof),
                validation,
            )
        };
        for _ in 0..3 {
            assert!(validate(&context, AnalysisInputValidation::Reuse));
        }
        assert_eq!(
            (memo.full_reads(), memo.tool_runs()),
            (2, 1),
            "reuse checks must neither re-hash artifacts nor re-run `go version`"
        );
        assert!(validate(&context, AnalysisInputValidation::CheckpointWrite));
        assert_eq!(
            (memo.full_reads(), memo.tool_runs()),
            (2, 2),
            "a checkpoint write re-runs `go version` but keeps unchanged digests"
        );

        // The worker is replaced while the scan runs: same length, new inode.
        let staged = fixture.path().join("go-worker.next");
        std::fs::write(&staged, "synthetic go worker v2\n")?;
        std::fs::rename(&staged, &artifact)?;
        assert!(
            !validate(&context, AnalysisInputValidation::CheckpointWrite),
            "a checkpoint write must not commit output under the replaced worker's old key"
        );
        assert!(!validate(&context, AnalysisInputValidation::Reuse));
        assert_eq!(memo.full_reads(), 3, "only the replaced worker is re-read");

        // Another scan in the same process recomputes every identity.
        std::fs::write(&artifact, "synthetic go worker v1\n")?;
        let next_scan = ToolFingerprintMemo::without_racy_window();
        let next_context = AnalysisExecutionContext {
            tool_fingerprints: &next_scan,
            ..context
        };
        assert!(validate(&next_context, AnalysisInputValidation::Reuse));
        assert_eq!((next_scan.full_reads(), next_scan.tool_runs()), (2, 1));
        Ok(())
    }

    /// A package-loader worker's small module is promoted to one whole-module
    /// typed unit.  When that unit exceeds the worker memory limit the
    /// re-split demotes it to package-bounded typed units, and the scheduler
    /// derives replacement work items for exactly those units: package
    /// loaders bound to the new plan, fresh chunk identities, checkpoint keys
    /// with the module context, and untouched siblings in the other stages.
    #[test]
    fn resplit_derives_package_bounded_replacements_for_a_promoted_unit() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?;
        std::fs::write(root.join("go.mod"), "module example.test/app\n\ngo 1.26\n")?;
        for name in ["core", "api", "cli"] {
            std::fs::create_dir(root.join(name))?;
            let import = if name == "core" {
                String::new()
            } else {
                "import _ \"example.test/app/core\"\n".to_owned()
            };
            std::fs::write(
                root.join(format!("{name}/{name}.go")),
                format!("package {name}\n\n{import}const Value = 1\n"),
            )?;
        }
        let config = crate::Config::default();
        let plan = plan_analysis_units(&root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.adapter == AnalysisAdapter::Go)
            .expect("one Go module");
        let boundary = AnalysisAdapterBoundary::for_capabilities(
            AnalysisAdapter::Go,
            &[
                "analysis-unit-v1".to_owned(),
                "analysis-source-batch-v1".to_owned(),
                "analysis-unit-typed-v1".to_owned(),
                ANALYSIS_LOADER_SCOPE_CAPABILITY.to_owned(),
                crate::analysis_split::ANALYSIS_GO_PACKAGE_LOADER_CAPABILITY.to_owned(),
            ],
        )
        .expect("package-loader boundary");
        assert!(boundary.loader_scope);
        let (current, batch_contexts, split_input) =
            split_plan_and_input_for_boundaries(&root, &config, &plan, None, vec![boundary])?;
        let typed = current.execution_units_for(&app.id, AnalysisStage::Typed);
        let semantic = current.execution_units_for(&app.id, AnalysisStage::Semantic);
        assert_eq!(
            typed.len(),
            1,
            "a small module is promoted to one typed unit"
        );
        assert_eq!(semantic.len(), 1, "and to one semantic unit");
        assert_eq!(
            typed[0].loader.kind,
            crate::analysis_split::AnalysisLoaderKind::Module
        );
        let promoted_id = typed[0].id.clone();
        let promoted_semantic_id = semantic[0].id.clone();

        let cancellation = crate::cancellation::CancellationToken::new();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "resplit",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let artifact = fixture.path().join("go-worker");
        std::fs::write(&artifact, "synthetic go worker\n")?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: artifact.clone().into_os_string(),
            leading_args: Vec::new(),
            display: "synthetic go worker".into(),
            artifact_path: artifact,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let resplit = AnalysisResplitContext {
            refinement_cache: None,
            split_input,
            adapters: vec![ResplitAdapter {
                adapter: AdapterKind::Go,
                spec: spec.clone(),
                unit_ids: vec![app.id.clone()],
                batch_contexts: vec![batch_contexts[&app.id].clone()],
                execution_digest: Some("execution".into()),
            }],
        };
        let original = source_batch_work_items(
            &context,
            &current,
            AdapterKind::Go,
            &spec,
            &[app],
            &resplit.adapters[0].batch_contexts,
            Some("execution"),
        );
        assert_eq!(
            original.len(),
            current.execution_units.len(),
            "one work item per execution unit"
        );
        assert!(
            original.iter().all(
                |(id, item)| item.request.as_ref().unwrap()["split"]["execution_unit_id"] == *id
            )
        );

        let outcome = crate::analysis_split::resplit_execution_unit(
            &plan,
            &current,
            &resplit.split_input,
            &promoted_id,
            crate::analysis_split::AnalysisResplitTrigger::WorkerMemory,
        )?;
        assert_eq!(
            outcome.outcome,
            crate::analysis_split::AnalysisResplitOutcome::Split
        );
        // One refinement demotes both promoted stages: the semantic stage is
        // not tried whole after the typed stage exceeded the worker's memory.
        assert_eq!(
            outcome
                .superseded_execution_unit_ids
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([promoted_id.clone(), promoted_semantic_id.clone()])
        );
        let replacement_stage = |stage: AnalysisStage| {
            outcome
                .plan
                .execution_units_for(&app.id, stage)
                .into_iter()
                .filter(|unit| outcome.replacement_execution_unit_ids.contains(&unit.id))
                .collect::<Vec<_>>()
        };
        let typed_replacements = replacement_stage(AnalysisStage::Typed);
        let semantic_replacements = replacement_stage(AnalysisStage::Semantic);
        assert_eq!(
            typed_replacements.len() + semantic_replacements.len(),
            outcome.replacement_execution_unit_ids.len()
        );
        assert!(!typed_replacements.is_empty() && !semantic_replacements.is_empty());
        assert!(
            typed_replacements
                .iter()
                .chain(&semantic_replacements)
                .all(|unit| unit.loader.kind == crate::analysis_split::AnalysisLoaderKind::Package),
            "replacements are package-bounded"
        );
        assert!(
            outcome.retained_execution_unit_ids.iter().all(|id| current
                .execution_unit(id)
                .unwrap()
                .stage
                == AnalysisStage::Syntax),
            "only the syntax batches are retained"
        );
        for id in &outcome.retained_execution_unit_ids {
            let (before, after) = (
                current.execution_unit(id).unwrap(),
                outcome.plan.execution_unit(id).unwrap(),
            );
            assert_eq!(
                (before.batch_index, before.batch_count),
                (after.batch_index, after.batch_count),
                "siblings keep their chunk numbering"
            );
        }

        let replacements = resplit.work_items(
            &context,
            &plan,
            &outcome.plan,
            &outcome
                .replacement_execution_unit_ids
                .iter()
                .cloned()
                .collect(),
        );
        assert_eq!(
            replacements.len(),
            outcome.replacement_execution_unit_ids.len()
        );
        // Chunk identity follows the owned paths alone, so a replacement that
        // owns the same paths as the promoted unit keeps its chunk ID and
        // ledger key; the execution unit ID and the loader binding differ.
        let superseded_work_ids = original
            .iter()
            .filter(|(id, _)| *id == promoted_id || *id == promoted_semantic_id)
            .map(|(_, item)| item.unit_id.clone())
            .collect::<Vec<_>>();
        assert_eq!(superseded_work_ids.len(), 2);
        let mut typed_index = 0;
        for (id, item) in &replacements {
            let request = item.request.as_ref().unwrap();
            assert!(outcome.replacement_execution_unit_ids.contains(id));
            assert_ne!(*id, promoted_id);
            assert_ne!(*id, promoted_semantic_id);
            assert_eq!(request["split"]["split_plan_id"], outcome.split_plan_id);
            assert_eq!(request["split"]["execution_unit_id"], json!(id));
            assert_eq!(request["split"]["loader"]["kind"], "package");
            let stage = request["stage"].as_str().unwrap();
            if stage == "typed" {
                assert_eq!(request["chunk_index"], json!(typed_index));
                assert_eq!(request["chunk_count"], json!(typed_replacements.len()));
                assert_eq!(
                    request["context_paths"],
                    json!(app.source_paths),
                    "typed context stays the owned module"
                );
                typed_index += 1;
            } else {
                assert_eq!(stage, "semantic");
            }
            assert_eq!(
                item.unit_id,
                format!(
                    "{}:{stage}:{}",
                    app.id,
                    request["chunk_id"].as_str().unwrap()
                )
            );
            let key = item.checkpoint_key.as_ref().expect("checkpoint key");
            assert_eq!(key.execution_digest, "execution");
            assert_eq!(
                key.input_digest,
                request["context_fingerprint"].as_str().unwrap()
            );
        }
        assert_eq!(typed_index, typed_replacements.len());
        Ok(())
    }

    #[test]
    fn resplit_of_pre_split_typed_batches_keeps_retained_work_item_numbering() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?;
        std::fs::write(root.join("go.mod"), "module example.test/app\n\ngo 1.26\n")?;
        for name in ["a", "b", "c"] {
            std::fs::write(
                root.join(format!("{name}.go")),
                format!("package app\n\nfunc {name}() {{}}\n"),
            )?;
        }
        let mut config = crate::Config::default();
        config.scan.max_unit_source_files = 2;
        config.scan.max_unit_source_bytes = 2_100;
        config.scan.max_context_source_bytes = 64_000;
        let plan = plan_analysis_units(&root, &config, None)?;
        let app = plan
            .executable_units()
            .into_iter()
            .find(|unit| unit.adapter == AnalysisAdapter::Go)
            .expect("one Go module");
        let boundary = AnalysisAdapterBoundary::go_package_loader();
        let (_, batch_contexts, measured) =
            split_plan_and_input_for_boundaries(&root, &config, &plan, None, vec![boundary])?;
        let split_input = AnalysisSplitInput {
            sizes: ["a.go", "b.go", "c.go"]
                .into_iter()
                .map(|path| (path.to_owned(), 1_000))
                .collect(),
            ..measured
        };
        let current = plan_analysis_split(&plan, &split_input)?;
        let typed = current.execution_units_for(&app.id, AnalysisStage::Typed);
        assert_eq!(typed.len(), 2);
        assert_eq!(
            (
                typed[0].batch_index,
                typed[0].batch_count,
                typed[0].ownership.source_paths.len()
            ),
            (0, 2, 2)
        );
        assert_eq!(
            (
                typed[1].batch_index,
                typed[1].batch_count,
                typed[1].ownership.source_paths.len()
            ),
            (1, 2, 1)
        );
        let sibling_id = typed[1].id.clone();
        let cancellation = crate::cancellation::CancellationToken::new();
        let context = AnalysisExecutionContext {
            root: &root,
            scan_id: "resplit-retained",
            config: &config,
            cache_mode: ScanCacheMode::Enabled,
            cancellation: &cancellation,
            tool_fingerprints: &crate::cache::ToolFingerprintMemo::default(),
        };
        let artifact = fixture.path().join("go-worker");
        std::fs::write(&artifact, "synthetic go worker\n")?;
        let spec = WorkerSpec {
            adapter: AdapterKind::Go,
            program: artifact.clone().into_os_string(),
            leading_args: Vec::new(),
            display: "synthetic go worker".into(),
            artifact_path: artifact,
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let unit_contexts = vec![batch_contexts[&app.id].clone()];
        let original = source_batch_work_items(
            &context,
            &current,
            AdapterKind::Go,
            &spec,
            &[app],
            &unit_contexts,
            Some("execution"),
        );
        let original_sibling = original
            .iter()
            .find(|(id, _)| *id == sibling_id)
            .expect("retained sibling work item");
        let sibling_chunk = (
            original_sibling.1.request.as_ref().unwrap()["chunk_index"].clone(),
            original_sibling.1.request.as_ref().unwrap()["chunk_count"].clone(),
        );
        let sibling_key = original_sibling
            .1
            .checkpoint_key
            .as_ref()
            .expect("checkpoint key")
            .clone();

        let outcome = crate::analysis_split::resplit_execution_unit(
            &plan,
            &current,
            &split_input,
            &typed[0].id,
            crate::analysis_split::AnalysisResplitTrigger::WorkerMemory,
        )?;
        assert_eq!(
            outcome.outcome,
            crate::analysis_split::AnalysisResplitOutcome::Split
        );
        assert!(outcome.retained_chunk_numbering_unchanged(&current));
        assert!(outcome.retained_execution_unit_ids.contains(&sibling_id));

        let resplit = AnalysisResplitContext {
            refinement_cache: None,
            split_input,
            adapters: vec![ResplitAdapter {
                adapter: AdapterKind::Go,
                spec: spec.clone(),
                unit_ids: vec![app.id.clone()],
                batch_contexts: vec![batch_contexts[&app.id].clone()],
                execution_digest: Some("execution".into()),
            }],
        };
        let retained_work = resplit.work_items(
            &context,
            &plan,
            &outcome.plan,
            &outcome
                .retained_execution_unit_ids
                .iter()
                .cloned()
                .collect(),
        );
        let after_sibling = retained_work
            .iter()
            .find(|(id, _)| *id == sibling_id)
            .expect("retained sibling after re-split");
        let request = after_sibling.1.request.as_ref().unwrap();
        assert_eq!(
            (
                request["chunk_index"].clone(),
                request["chunk_count"].clone()
            ),
            sibling_chunk,
            "retained sibling keeps the chunk numbering already on its ledger row"
        );
        assert_eq!(
            after_sibling.1.checkpoint_key.as_ref().unwrap(),
            &sibling_key,
            "retained sibling keeps its checkpoint key"
        );
        let replacements = resplit.work_items(
            &context,
            &plan,
            &outcome.plan,
            &outcome
                .replacement_execution_unit_ids
                .iter()
                .cloned()
                .collect(),
        );
        assert_eq!(
            replacements.len(),
            outcome.replacement_execution_unit_ids.len()
        );
        assert!(replacements.iter().all(|(id, item)| {
            outcome.replacement_execution_unit_ids.contains(id)
                && item.checkpoint_key.as_ref() != Some(&sibling_key)
        }));
        Ok(())
    }

    #[test]
    fn unit_owner_index_matches_reference_owner_selection() -> Result<()> {
        use std::fs;

        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("a/sub"))?;
        fs::create_dir_all(root.path().join("apps/web"))?;
        fs::create_dir_all(root.path().join("apps/web-admin"))?;
        fs::write(root.path().join("package.json"), r#"{"name":"root"}"#)?;
        fs::write(root.path().join("index.ts"), "export const r = 1;\n")?;
        fs::write(root.path().join("a/package.json"), r#"{"name":"a"}"#)?;
        fs::write(root.path().join("a/sub/f.ts"), "export const a = 1;\n")?;
        fs::write(
            root.path().join("apps/web/package.json"),
            r#"{"name":"web"}"#,
        )?;
        fs::write(
            root.path().join("apps/web/main.ts"),
            "export const w = 1;\n",
        )?;
        fs::write(
            root.path().join("apps/web-admin/package.json"),
            r#"{"name":"web-admin"}"#,
        )?;
        fs::write(
            root.path().join("apps/web-admin/main.ts"),
            "export const wa = 1;\n",
        )?;

        let plan = plan_analysis_units(root.path(), &crate::Config::default(), None)?;
        let index = UnitOwnerIndex::new(&plan, AnalysisAdapter::Web);
        let reference_owner = |path: &str| {
            plan.executable_units()
                .into_iter()
                .filter(|unit| {
                    unit.adapter == AnalysisAdapter::Web
                        && (unit.unit_root == "."
                            || path.starts_with(&format!("{}/", unit.unit_root)))
                })
                .max_by_key(|unit| unit.unit_root.len())
                .or_else(|| {
                    plan.executable_units().into_iter().find(|unit| {
                        unit.adapter == AnalysisAdapter::Web
                            && unit.manifest_paths.iter().any(|manifest| manifest == path)
                    })
                })
        };
        let probes = [
            "index.ts",
            "a",
            "a/sub/f.ts",
            "ab/other.ts",
            "apps/web",
            "apps/web/main.ts",
            "apps/web-admin/main.ts",
            "package.json",
        ];
        assert_eq!(probes.len(), 8);
        for probe in probes {
            assert_eq!(
                index.owner(probe).map(|u| u.id.as_str()),
                reference_owner(probe).map(|u| u.id.as_str()),
                "owner mismatch for {probe:?}"
            );
        }
        // A unit owns only paths strictly below its root (`"{unit_root}/..."`),
        // so `path == unit_root` (without trailing `/`) must fall back to the
        // root unit `.`.
        assert_eq!(
            index.owner("apps/web").map(|u| u.unit_root.as_str()),
            Some(".")
        );
        assert_eq!(index.owner("a").map(|u| u.unit_root.as_str()), Some("."));
        let executable = plan.executable_units();
        assert_eq!(executable.len(), 4);
        for unit in executable {
            assert_eq!(
                index
                    .owner_of_unit_root(&unit.unit_root)
                    .map(|u| u.id.as_str()),
                index
                    .owner(&format!("{}/_", unit.unit_root))
                    .map(|u| u.id.as_str()),
                "owner_of_unit_root mismatch for {:?}",
                unit.unit_root
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn batch_file_digest_cache_rejects_seeded_file_under_escaping_parent_symlink() -> Result<()> {
        use crate::cache::PreflightFileWitness;
        use std::fs;

        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        fs::write(outside.path().join("escape.ts"), "export const x = 1;\n")?;
        std::os::unix::fs::symlink(outside.path(), root.path().join("linked_dir"))?;
        fs::create_dir_all(root.path().join("src"))?;
        fs::write(root.path().join("src/inside.ts"), "export const y = 2;\n")?;

        let mut files = HashMap::new();
        // Leaf `linked_dir/escape.ts` is a regular file (`is_symlink: false`),
        // but its parent directory `linked_dir` escapes `root`.
        files.insert(
            "linked_dir/escape.ts".to_owned(),
            PreflightFileWitness {
                sha256: [1_u8; 32],
                length: 20,
                stamp: None,
                is_symlink: false,
            },
        );
        files.insert(
            "src/inside.ts".to_owned(),
            PreflightFileWitness {
                sha256: [2_u8; 32],
                length: 20,
                stamp: None,
                is_symlink: false,
            },
        );
        let witness = PreflightInventorySnapshot {
            paths: vec![
                "linked_dir/escape.ts".to_owned(),
                "src/inside.ts".to_owned(),
            ],
            non_store_paths: vec![
                "linked_dir/escape.ts".to_owned(),
                "src/inside.ts".to_owned(),
            ],
            files,
            declarations: Default::default(),
            has_symlinks: false,
            all_digest: String::new(),
        };

        let mut cache = BatchFileDigestCache::new(root.path(), None, Some(&witness))?;
        assert_eq!(cache.digest_for("src/inside.ts")?, Some([2_u8; 32]));
        let err = cache
            .digest_for("linked_dir/escape.ts")
            .expect_err("file under escaping parent symlink must fail closed");
        assert!(
            err.to_string()
                .contains("analysis context escapes repository root")
        );
        Ok(())
    }
}
