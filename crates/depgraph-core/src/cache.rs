use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use depgraph_store::{CacheKey, CacheLayer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    build::BuildAudit,
    compiler_invocation::{
        RustCompilerInvocationLedger, validate_compiler_invocation_ledger_identity,
    },
    compiler_mir::{RustCompilerMirLedger, validate_compiler_mir_ledger_identity},
    compiler_pack::{COMPILER_PRECISE_CONTRACT_VERSION, CompilerPackAttestation},
    compiler_precise::RustCargoUnitGraph,
    config::Config,
    go_dependency_witness::{
        GO_DEPENDENCY_WITNESS_SCHEMA, GoDependencyWitness, compute_go_dependency_witness,
        recompute_go_dependency_witness,
    },
    repository_inventory::{
        build_repository_file_inventory,
        go_embed::{self, EmbedDirectives, EmbedInput},
        is_explicitly_excluded, supplemental_go_sources,
    },
    worker::{
        self, AdapterKind, WorkerSpec, path_outside_root,
        repository::AdapterKind as RepositoryAdapter, resolve_safe_executable, sanitized_path,
    },
};

mod tool_fingerprint;

pub(crate) use tool_fingerprint::{
    FileStamp, RACY_STAMP_WINDOW, RuntimeVersionCache, ToolFingerprintMemo, ToolOutputCheck,
    file_stamp_from_metadata,
};
use tool_fingerprint::{ToolKey, ToolProbe};

pub const COMPILER_PRECISE_CACHE_CONTRACT_VERSION: &str =
    "rust-compiler-precise-validated-cache-v1";
pub const COMPILER_PRECISE_CACHE_ENTRY_SCHEMA_VERSION: &str =
    "depgraph-rust-compiler-precise-cache-entry-v1";

const CACHE_MAX_FILES: usize = 100_000;
const CACHE_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const CACHE_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const RUST_TOOLCHAIN_BASELINE: &str = crate::RUST_SYSROOT_TOOLCHAIN_VERSION;
const RUSTC_BASELINE_COMMIT: &str = crate::RUST_SYSROOT_TOOLCHAIN_COMMIT;
const CARGO_BASELINE_COMMIT: &str = "6b5fa4792519f6f5da5af5cc67d7f00ae8170532";
const CACHE_TOOL_TIMEOUT: Duration = Duration::from_secs(5);
const CACHE_TOOL_OUTPUT_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct ScanCachePlan {
    pub syntax: CacheKey,
    pub semantic: Option<CacheKey>,
    pub semantic_reject_reason: Option<&'static str>,
    pub(crate) manifests_digest: String,
    pub(crate) go_dependency_witness: GoDependencyWitness,
    pub(crate) symlink_proofs: Vec<SymlinkProof>,
}

#[derive(Debug, Clone)]
pub(crate) struct PreflightFileWitness {
    pub(crate) sha256: [u8; 32],
    pub(crate) length: u64,
    pub(crate) stamp: Option<FileStamp>,
    pub(crate) is_symlink: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PreflightInventorySnapshot {
    pub(crate) paths: Vec<String>,
    pub(crate) non_store_paths: Vec<String>,
    pub(crate) files: HashMap<String, PreflightFileWitness>,
    pub(crate) declarations: String,
    pub(crate) has_symlinks: bool,
    pub(crate) all_digest: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub(crate) enum ScanCachePreparation {
    Ready(ScanCachePlan),
    Rejected(CacheRejection),
}

#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[error("{reason}")]
pub(crate) struct CacheRejection {
    pub reason: &'static str,
    pub path: Option<String>,
}

impl CacheRejection {
    fn new(reason: &'static str) -> Self {
        Self { reason, path: None }
    }

    fn at_path(reason: &'static str, path: &str) -> Self {
        Self {
            reason,
            path: Some(path.to_owned()),
        }
    }
}

impl ScanCachePlan {
    pub(crate) fn has_symlink_proofs(&self) -> bool {
        !self.symlink_proofs.is_empty()
    }
}

#[derive(Debug)]
struct InventoryFile {
    relative: String,
    path: PathBuf,
    length: u64,
    manifest: bool,
    generated: bool,
    symlink: Option<SymlinkObservation>,
    before_stamp: Option<FileStamp>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct SymlinkObservation {
    link_target: String,
    cache_identity: String,
    canonical_target: PathBuf,
    length: u64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct SymlinkProof {
    relative: String,
    observation: SymlinkObservation,
    content_digest: String,
}

#[derive(Debug)]
pub(crate) struct InventoryFingerprints {
    pub(crate) all: String,
    pub(crate) manifests: String,
    generated: String,
    go_dependency_witness: GoDependencyWitness,
    symlink_proofs: Vec<SymlinkProof>,
    witness: Option<PreflightInventorySnapshot>,
}

impl ScanCachePreparation {
    /// Python の入力は inventory.all に含まれる。全体のキーだけに実行環境を加え、
    /// Rust / Go / Web の個別チェックポイントには影響させない。
    pub(crate) async fn with_python(
        self,
        spec: Option<&WorkerSpec<RepositoryAdapter>>,
        memo: &ToolFingerprintMemo,
        root: &Path,
        cancellation: &crate::CancellationToken,
    ) -> Self {
        let Some(spec) = spec else {
            return self;
        };
        let Self::Ready(mut plan) = self else {
            return self;
        };
        let Ok(fingerprint) = python_fingerprint(spec, memo, root, cancellation).await else {
            return Self::Rejected(CacheRejection::new("python-fingerprint-unavailable"));
        };
        plan.syntax
            .dimensions
            .insert("python_worker".into(), fingerprint);
        plan.syntax = CacheKey::new(CacheLayer::Syntax, plan.syntax.dimensions);
        if let Some(mut semantic) = plan.semantic.take() {
            semantic
                .dimensions
                .insert("syntax_key".into(), plan.syntax.key.clone());
            plan.semantic = Some(CacheKey::new(CacheLayer::Semantic, semantic.dimensions));
        }
        Self::Ready(plan)
    }
}

async fn python_fingerprint(
    spec: &WorkerSpec<RepositoryAdapter>,
    memo: &ToolFingerprintMemo,
    root: &Path,
    cancellation: &crate::CancellationToken,
) -> Result<String, ()> {
    worker::validate_worker_root_confinement(spec, root).map_err(|_| ())?;
    let runtime = resolve_safe_executable("python3", root)
        .map_err(|_| ())?
        .canonicalize()
        .map_err(|_| ())?;
    let executable = memo.artifact_digest(&runtime)?;
    let script = if spec.leading_args.iter().any(|arg| arg == "-c") {
        None
    } else {
        Some(memo.artifact_digest(&spec.artifact_path)?)
    };
    let version = worker::probe_toolchain_version_with_cancellation(
        "python3",
        "--version",
        root,
        cancellation,
    )
    .await
    .map_err(|_| ())?;
    let handshake = worker::probe_worker_version_with_cancellation(spec, root, cancellation)
        .await
        .map_err(|_| ())?;
    if !matches!(
        crate::doctor::parse_worker_handshake(&handshake),
        Some(("depgraph-python-worker", _, "1.0"))
    ) || !memo.artifact_unchanged(&runtime, &executable)
        || script
            .as_ref()
            .is_some_and(|observation| !memo.artifact_unchanged(&spec.artifact_path, observation))
    {
        return Err(());
    }
    let source: [u8; 32] = script.map_or_else(
        || Sha256::digest(worker::PYTHON_SOURCE.as_bytes()).into(),
        |s| s.digest,
    );
    Ok(digest_serialized(
        "python-worker-v1",
        &(source, handshake, executable.digest, version),
    ))
}

#[cfg(test)]
pub(crate) fn prepare_scan_cache(
    root: &Path,
    config: &Config,
    workers: &[(AdapterKind, WorkerSpec)],
    store_path: Option<&Path>,
    profile_plan_id: &str,
) -> ScanCachePreparation {
    prepare_scan_cache_with(
        &ToolFingerprintMemo::disabled(),
        ToolOutputCheck::Rerun,
        root,
        config,
        workers,
        store_path,
        profile_plan_id,
        None,
        false,
    )
    .0
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_scan_cache_with(
    memo: &ToolFingerprintMemo,
    check: ToolOutputCheck,
    root: &Path,
    config: &Config,
    workers: &[(AdapterKind, WorkerSpec)],
    store_path: Option<&Path>,
    profile_plan_id: &str,
    existing_inventory: Option<&[String]>,
    capture_witness: bool,
) -> (ScanCachePreparation, Option<PreflightInventorySnapshot>) {
    let mut inventory =
        match fingerprint_inventory_inner(root, store_path, existing_inventory, capture_witness) {
            Ok(value) => value,
            Err(rejection) => return (ScanCachePreparation::Rejected(rejection), None),
        };
    let witness = inventory.witness.take();
    let preparation = prepare_scan_cache_from_inventory(
        memo,
        check,
        root,
        config,
        workers,
        profile_plan_id,
        inventory,
    );
    (preparation, witness)
}

pub(crate) fn fingerprint_inventory_fresh(
    root: &Path,
    store_path: Option<&Path>,
) -> Result<InventoryFingerprints, CacheRejection> {
    fingerprint_inventory_inner(root, store_path, None, false)
}

pub(crate) fn prepare_scan_cache_from_inventory(
    memo: &ToolFingerprintMemo,
    check: ToolOutputCheck,
    root: &Path,
    config: &Config,
    workers: &[(AdapterKind, WorkerSpec)],
    profile_plan_id: &str,
    inventory: InventoryFingerprints,
) -> ScanCachePreparation {
    let adapter = match fingerprint_adapters_with(memo, workers) {
        Ok(value) => value,
        Err(()) => {
            return ScanCachePreparation::Rejected(CacheRejection::new(
                "adapter-fingerprint-unavailable",
            ));
        }
    };
    // 除外と対象言語は構文解析の入力範囲を変える。環境の選択は semantic の profile に含める。
    let scan_contract = if config.selected_languages.is_empty() {
        digest_serialized("scan-contract-v1", &config.scan)
    } else {
        digest_serialized(
            "scan-selection-v1",
            &(&config.scan, &config.selected_languages),
        )
    };

    let syntax = CacheKey::new(
        CacheLayer::Syntax,
        BTreeMap::from([
            ("adapter_protocol".to_owned(), adapter.clone()),
            ("file_content".to_owned(), inventory.all.clone()),
            ("scan_contract".to_owned(), scan_contract),
        ]),
    );
    if !inventory.go_dependency_witness.is_cacheable() {
        return ScanCachePreparation::Ready(ScanCachePlan {
            syntax,
            semantic: None,
            semantic_reject_reason: Some("dependency-witness-unavailable"),
            manifests_digest: inventory.manifests,
            go_dependency_witness: inventory.go_dependency_witness,
            symlink_proofs: inventory.symlink_proofs,
        });
    }
    let toolchain = match fingerprint_toolchains_with(memo, root, workers, check) {
        Ok(value) => value,
        Err(()) => {
            return ScanCachePreparation::Ready(ScanCachePlan {
                syntax,
                semantic: None,
                semantic_reject_reason: Some("toolchain-fingerprint-unavailable"),
                manifests_digest: inventory.manifests,
                go_dependency_witness: inventory.go_dependency_witness,
                symlink_proofs: inventory.symlink_proofs,
            });
        }
    };
    let manifests_digest = inventory.manifests.clone();
    let semantic = CacheKey::new(
        CacheLayer::Semantic,
        BTreeMap::from([
            ("adapter_protocol".to_owned(), adapter),
            ("config".to_owned(), digest_serialized("config-v1", config)),
            (
                "dependency_snapshot".to_owned(),
                inventory.manifests.clone(),
            ),
            (
                "go_dependency_witness".to_owned(),
                inventory.go_dependency_witness.fingerprint().to_owned(),
            ),
            (
                "go_dependency_witness_schema".to_owned(),
                GO_DEPENDENCY_WITNESS_SCHEMA.to_owned(),
            ),
            ("generated_artifact".to_owned(), inventory.generated),
            ("manifest_lock_config".to_owned(), inventory.manifests),
            (
                "profile".to_owned(),
                digest_serialized("profile-v1", &config.profiles),
            ),
            ("profile_plan".to_owned(), profile_plan_id.to_owned()),
            ("syntax_key".to_owned(), syntax.key.clone()),
            ("toolchain_framework".to_owned(), toolchain),
        ]),
    );
    ScanCachePreparation::Ready(ScanCachePlan {
        syntax,
        semantic: Some(semantic),
        semantic_reject_reason: None,
        manifests_digest,
        go_dependency_witness: inventory.go_dependency_witness,
        symlink_proofs: inventory.symlink_proofs,
    })
}

pub(crate) fn validate_scan_cache_hit_inputs(
    root: &Path,
    plan: &ScanCachePlan,
) -> Result<(), CacheRejection> {
    for proof in &plan.symlink_proofs {
        validate_symlink_proof(root, proof)?;
    }
    let observed = recompute_go_dependency_witness(root);
    if observed != plan.go_dependency_witness {
        return Err(CacheRejection::new(
            "go-dependency-witness-changed-before-cache-hit-promotion",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildCacheInput {
    pub base_snapshot_id: String,
    pub root_in_scan: String,
    pub adapter: String,
    pub adapter_version: String,
    pub adapter_artifact_digest: String,
    pub command_plan_digest: String,
    pub environment_key_set_digest: String,
    pub manifest_lock_config_digest: String,
    pub profile_id: String,
    pub protocol_version: String,
    pub source_root_digest: String,
    pub staging_metadata_digest: String,
    pub target: Option<String>,
    pub toolchain_executable_digest: String,
    pub toolchain_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CompilerPreciseCacheInput {
    pub base_snapshot_id: String,
    pub root_in_scan: String,
    pub profile_selection_plan_id: String,
    pub repository_content_digest: String,
    pub source_root_digest: String,
    pub manifest_lock_config_digest: String,
    pub staging_metadata_digest: String,
    pub cargo_dependency_cache_digest: String,
    pub compiler_pack_attestation: CompilerPackAttestation,
    pub rustc_commit: String,
    pub command_plan_input_digest: String,
    pub host_tool_identity_digest: String,
    pub approved_environment_digest: String,
    pub engine_digest: String,
    pub target: String,
    pub contract_identity_digest: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompilerPreciseCachedEvidence {
    pub schema_version: String,
    pub cache_contract_version: String,
    pub effective_input_identity: String,
    pub base_snapshot_id: String,
    pub compiler_pack_attestation: CompilerPackAttestation,
    pub unit_graph: RustCargoUnitGraph,
    pub invocation_ledger: RustCompilerInvocationLedger,
    pub mir_ledger: RustCompilerMirLedger,
    pub validated_output_digest: String,
}

fn root_in_scan_digest(root_in_scan: &str) -> String {
    digest_bytes("build-root-in-scan-v1", root_in_scan.as_bytes())
}

pub fn build_cache_key(input: &BuildCacheInput) -> CacheKey {
    CacheKey::new(
        CacheLayer::Build,
        BTreeMap::from([
            ("adapter".to_owned(), input.adapter.clone()),
            (
                "adapter_artifact".to_owned(),
                input.adapter_artifact_digest.clone(),
            ),
            ("adapter_version".to_owned(), input.adapter_version.clone()),
            ("base_snapshot".to_owned(), input.base_snapshot_id.clone()),
            ("command_plan".to_owned(), input.command_plan_digest.clone()),
            (
                "environment_keys".to_owned(),
                input.environment_key_set_digest.clone(),
            ),
            (
                "manifest_lock_config".to_owned(),
                input.manifest_lock_config_digest.clone(),
            ),
            ("profile".to_owned(), input.profile_id.clone()),
            ("protocol".to_owned(), input.protocol_version.clone()),
            (
                "root_in_scan".to_owned(),
                root_in_scan_digest(&input.root_in_scan),
            ),
            ("source".to_owned(), input.source_root_digest.clone()),
            (
                "staging_metadata".to_owned(),
                input.staging_metadata_digest.clone(),
            ),
            (
                "target".to_owned(),
                input.target.as_deref().unwrap_or("host").to_owned(),
            ),
            (
                "toolchain_executable".to_owned(),
                input.toolchain_executable_digest.clone(),
            ),
            (
                "toolchain_version".to_owned(),
                digest_bytes(
                    "build-toolchain-version-v1",
                    input.toolchain_version.as_bytes(),
                ),
            ),
        ]),
    )
}

pub fn compiler_precise_cache_key(input: &CompilerPreciseCacheInput) -> CacheKey {
    CacheKey::new(
        CacheLayer::CompilerPrecise,
        BTreeMap::from([
            (
                "approved_environment".to_owned(),
                input.approved_environment_digest.clone(),
            ),
            ("base_snapshot".to_owned(), input.base_snapshot_id.clone()),
            (
                "cargo_dependency_cache".to_owned(),
                input.cargo_dependency_cache_digest.clone(),
            ),
            (
                "cargo_executable".to_owned(),
                input.compiler_pack_attestation.cargo_sha256.clone(),
            ),
            (
                "command_plan".to_owned(),
                input.command_plan_input_digest.clone(),
            ),
            (
                "compiler_pack_closed_tree".to_owned(),
                input.compiler_pack_attestation.closed_tree_sha256.clone(),
            ),
            (
                "compiler_pack_manifest".to_owned(),
                input.compiler_pack_attestation.manifest_sha256.clone(),
            ),
            (
                "contract_identity".to_owned(),
                input.contract_identity_digest.clone(),
            ),
            ("engine".to_owned(), input.engine_digest.clone()),
            (
                "host".to_owned(),
                input.compiler_pack_attestation.host.clone(),
            ),
            (
                "host_tools".to_owned(),
                input.host_tool_identity_digest.clone(),
            ),
            (
                "manifest_lock_config".to_owned(),
                input.manifest_lock_config_digest.clone(),
            ),
            (
                "profile_plan".to_owned(),
                input.profile_selection_plan_id.clone(),
            ),
            (
                "query".to_owned(),
                input.compiler_pack_attestation.query_sha256.clone(),
            ),
            (
                "repository_content".to_owned(),
                input.repository_content_digest.clone(),
            ),
            (
                "root_in_scan".to_owned(),
                root_in_scan_digest(&input.root_in_scan),
            ),
            (
                "rustc".to_owned(),
                input.compiler_pack_attestation.rustc_sha256.clone(),
            ),
            ("rustc_commit".to_owned(), input.rustc_commit.clone()),
            (
                "source_closure".to_owned(),
                input.source_root_digest.clone(),
            ),
            (
                "staging_metadata".to_owned(),
                input.staging_metadata_digest.clone(),
            ),
            ("target".to_owned(), input.target.clone()),
            (
                "wrapper".to_owned(),
                input.compiler_pack_attestation.wrapper_sha256.clone(),
            ),
        ]),
    )
}

pub fn validate_compiler_precise_cached_evidence(
    evidence: &CompilerPreciseCachedEvidence,
    input: &CompilerPreciseCacheInput,
    key: &CacheKey,
) -> anyhow::Result<()> {
    if evidence.schema_version != COMPILER_PRECISE_CACHE_ENTRY_SCHEMA_VERSION
        || evidence.cache_contract_version != COMPILER_PRECISE_CACHE_CONTRACT_VERSION
        || evidence.effective_input_identity != key.key
        || evidence.base_snapshot_id != input.base_snapshot_id
        || evidence.compiler_pack_attestation != input.compiler_pack_attestation
        || evidence.compiler_pack_attestation.contract_version != COMPILER_PRECISE_CONTRACT_VERSION
        || !is_lower_sha256(&evidence.validated_output_digest)
    {
        anyhow::bail!("compiler-precise cache entry identity is invalid");
    }
    validate_compiler_invocation_ledger_identity(
        &evidence.invocation_ledger,
        &evidence.unit_graph,
    )?;
    validate_compiler_mir_ledger_identity(
        &evidence.mir_ledger,
        &evidence.unit_graph,
        &evidence.invocation_ledger,
        &evidence.compiler_pack_attestation,
    )?;
    Ok(())
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn validate_build_cache_input(input: &BuildCacheInput, audit: &BuildAudit) -> bool {
    audit.validated_output_digest.is_some()
        && audit.adapter == input.adapter
        && audit.adapter_version == input.adapter_version
        && audit.command_plan_digest == input.command_plan_digest
        && audit.environment_key_set_digest == input.environment_key_set_digest
        && audit.profile_id == input.profile_id
        && audit.schema_version == input.protocol_version
        && audit.source_root_digest == input.source_root_digest
        && audit.target == input.target
        && audit.toolchain_executable_digest == input.toolchain_executable_digest
        && audit.toolchain_version.as_deref() == Some(input.toolchain_version.as_str())
}

const PARALLEL_HASH_MIN_FILES: usize = 64;
const PARALLEL_HASH_MAX_FILE_BYTES: u64 = 256 * 1024;
const PARALLEL_HASH_BATCH_FILES: usize = 256;
const PARALLEL_HASH_BATCH_BYTES: u64 = 4 * 1024 * 1024;
const PARALLEL_HASH_MAX_THREADS: usize = 8;

struct StoreArtifactMatcher {
    store_path: PathBuf,
    parent: Option<PathBuf>,
    wal_name: Option<OsString>,
    shm_name: Option<OsString>,
}

impl StoreArtifactMatcher {
    fn new(store_path: Option<PathBuf>) -> Option<Self> {
        let store_path = store_path?;
        let parent = store_path.parent().map(Path::to_path_buf);
        let (wal_name, shm_name) = match store_path.file_name().and_then(|name| name.to_str()) {
            Some(name) => (
                Some(OsString::from(format!("{name}-wal"))),
                Some(OsString::from(format!("{name}-shm"))),
            ),
            None => (None, None),
        };
        Some(Self {
            store_path,
            parent,
            wal_name,
            shm_name,
        })
    }

    fn matches(&self, path: &Path) -> bool {
        if path == self.store_path {
            return true;
        }
        let (Some(wal), Some(shm)) = (&self.wal_name, &self.shm_name) else {
            return false;
        };
        path.parent() == self.parent.as_deref()
            && path
                .file_name()
                .is_some_and(|name| name == wal.as_os_str() || name == shm.as_os_str())
    }
}

fn parallel_hash_threads(item_count: usize) -> usize {
    if item_count < PARALLEL_HASH_MIN_FILES {
        return 1;
    }
    thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(PARALLEL_HASH_MAX_THREADS)
        .min(item_count / 16)
        .max(1)
}

struct VerifiedRegularFile {
    bytes: Vec<u8>,
    witness: Option<([u8; 32], Option<FileStamp>)>,
}

fn read_verified_regular_file(
    file: &InventoryFile,
    capture_witness: bool,
) -> Result<VerifiedRegularFile, CacheRejection> {
    let bytes = fs::read(&file.path)
        .map_err(|_| CacheRejection::at_path("inventory-read-failed", &file.relative))?;
    if bytes.len() as u64 != file.length {
        return Err(CacheRejection::at_path(
            "input-changed-during-fingerprint",
            &file.relative,
        ));
    }
    let observed = fs::metadata(&file.path)
        .map_err(|_| CacheRejection::at_path("inventory-read-failed", &file.relative))?;
    if !observed.is_file() || observed.len() != file.length {
        return Err(CacheRejection::at_path(
            "input-changed-during-fingerprint",
            &file.relative,
        ));
    }
    let witness = capture_witness.then(|| {
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let stamp = file
            .before_stamp
            .filter(|stamp| file_stamp_from_metadata(&observed, RACY_STAMP_WINDOW) == Some(*stamp));
        (digest, stamp)
    });
    Ok(VerifiedRegularFile { bytes, witness })
}

fn read_regular_batch_parallel(
    batch: &[InventoryFile],
    capture_witness: bool,
) -> Vec<Result<VerifiedRegularFile, CacheRejection>> {
    let threads = parallel_hash_threads(batch.len());
    if threads <= 1 {
        return batch
            .iter()
            .map(|file| read_verified_regular_file(file, capture_witness))
            .collect();
    }
    let chunk_size = batch.len().div_ceil(threads);
    let mut results = Vec::with_capacity(batch.len());
    thread::scope(|scope| {
        let handles = batch
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|file| read_verified_regular_file(file, capture_witness))
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        for handle in handles {
            results.extend(
                handle
                    .join()
                    .expect("inventory hash worker thread must not panic"),
            );
        }
    });
    results
}

#[cfg(test)]
fn fingerprint_inventory(
    root: &Path,
    store_path: Option<&Path>,
) -> Result<InventoryFingerprints, CacheRejection> {
    fingerprint_inventory_inner(root, store_path, None, false)
}

fn fingerprint_inventory_inner(
    root: &Path,
    store_path: Option<&Path>,
    existing_inventory: Option<&[String]>,
    capture_witness: bool,
) -> Result<InventoryFingerprints, CacheRejection> {
    let root = root
        .canonicalize()
        .map_err(|_| CacheRejection::new("inventory-unavailable"))?;
    let store_matcher =
        StoreArtifactMatcher::new(store_path.and_then(|path| path.canonicalize().ok()));
    let mut files = Vec::new();
    let mut total = 0_u64;
    let owned_inventory;
    let inventory_paths: &[String] = match existing_inventory {
        Some(paths) => paths,
        None => {
            owned_inventory = build_repository_file_inventory(&root)
                .map_err(|_| CacheRejection::new("inventory-unavailable"))?;
            &owned_inventory.paths
        }
    };
    let mut witness_paths = Vec::with_capacity(inventory_paths.len());
    let mut has_symlinks = false;
    for relative in inventory_paths {
        let path = root.join(relative);
        if store_matcher
            .as_ref()
            .is_some_and(|matcher| matcher.matches(&path))
        {
            continue;
        }
        witness_paths.push(relative.clone());
        if relative.is_empty()
            || relative.starts_with('/')
            || relative.split('/').any(|component| component == "..")
            || relative.chars().any(char::is_control)
        {
            return Err(CacheRejection::new("invalid-relative-path"));
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|_| CacheRejection::at_path("inventory-unavailable", relative))?;
        let (content_path, length, symlink, before_stamp) = if metadata.file_type().is_symlink() {
            has_symlinks = true;
            let observation = observe_confined_symlink(&root, &path, relative)?;
            (
                observation.canonical_target.clone(),
                observation.length,
                Some(observation),
                None,
            )
        } else if metadata.is_file() {
            let stamp = capture_witness
                .then(|| file_stamp_from_metadata(&metadata, RACY_STAMP_WINDOW))
                .flatten();
            (path, metadata.len(), None, stamp)
        } else {
            return Err(CacheRejection::at_path(
                "unsupported-filesystem-entry",
                relative,
            ));
        };
        if length > CACHE_MAX_FILE_BYTES {
            return Err(CacheRejection::at_path("file-size-limit", relative));
        }
        total = total
            .checked_add(length)
            .ok_or_else(|| CacheRejection::at_path("inventory-size-limit", relative))?;
        if total > CACHE_MAX_TOTAL_BYTES {
            return Err(CacheRejection::at_path("inventory-size-limit", relative));
        }
        if files.len() >= CACHE_MAX_FILES {
            return Err(CacheRejection::at_path("inventory-file-limit", relative));
        }
        files.push(InventoryFile {
            manifest: is_manifest_lock_or_config(relative),
            generated: is_generated_artifact(relative),
            relative: relative.to_owned(),
            path: content_path,
            length,
            symlink,
            before_stamp,
        });
    }
    files.sort_by(|left, right| left.relative.cmp(&right.relative));

    let mut all = Sha256::new();
    all.update(b"depgraph-cache-inventory-v1\0");
    let mut manifests = Sha256::new();
    manifests.update(b"depgraph-cache-manifests-v1\0");
    let mut generated = Sha256::new();
    generated.update(b"depgraph-cache-generated-v1\0");
    let mut symlink_proofs = Vec::new();
    let mut witness_files = if capture_witness {
        HashMap::with_capacity(files.len())
    } else {
        HashMap::new()
    };

    let mut index = 0;
    while index < files.len() {
        let can_batch = files.len() >= PARALLEL_HASH_MIN_FILES
            && files[index].symlink.is_none()
            && files[index].length <= PARALLEL_HASH_MAX_FILE_BYTES;
        if can_batch {
            let start = index;
            let mut batch_bytes = 0_u64;
            while index < files.len()
                && index - start < PARALLEL_HASH_BATCH_FILES
                && files[index].symlink.is_none()
                && files[index].length <= PARALLEL_HASH_MAX_FILE_BYTES
                && (index == start
                    || batch_bytes + files[index].length <= PARALLEL_HASH_BATCH_BYTES)
            {
                batch_bytes += files[index].length;
                index += 1;
            }
            let batch = &files[start..index];
            let outcomes = read_regular_batch_parallel(batch, capture_witness);
            for (file, outcome) in batch.iter().zip(outcomes) {
                let VerifiedRegularFile {
                    bytes,
                    witness: file_witness,
                } = outcome?;
                if file.relative.rsplit('/').next() != Some(".depgraph.toml") {
                    update_inventory_entry_digest(&mut all, file, &bytes);
                }
                if file.manifest {
                    update_inventory_entry_digest(&mut manifests, file, &bytes);
                }
                if file.generated {
                    update_inventory_entry_digest(&mut generated, file, &bytes);
                }
                if let Some((sha256, stamp)) = file_witness {
                    go_embed::remember_source(&file.relative, stamp, &bytes);
                    witness_files.insert(
                        file.relative.clone(),
                        PreflightFileWitness {
                            sha256,
                            length: file.length,
                            stamp,
                            is_symlink: false,
                        },
                    );
                }
            }
            continue;
        }
        let file = &files[index];
        index += 1;
        let bytes = fs::read(&file.path)
            .map_err(|_| CacheRejection::at_path("inventory-read-failed", &file.relative))?;
        if bytes.len() as u64 != file.length {
            return Err(CacheRejection::at_path(
                "input-changed-during-fingerprint",
                &file.relative,
            ));
        }
        if file.relative.rsplit('/').next() != Some(".depgraph.toml") {
            update_inventory_entry_digest(&mut all, file, &bytes);
        }
        if file.manifest {
            update_inventory_entry_digest(&mut manifests, file, &bytes);
        }
        if file.generated {
            update_inventory_entry_digest(&mut generated, file, &bytes);
        }
        let observed = fs::metadata(&file.path)
            .map_err(|_| CacheRejection::at_path("inventory-read-failed", &file.relative))?;
        if observed.len() != file.length {
            return Err(CacheRejection::at_path(
                "input-changed-during-fingerprint",
                &file.relative,
            ));
        }
        if let Some(expected) = &file.symlink {
            let link_path = root.join(&file.relative);
            let observed_link = observe_confined_symlink(&root, &link_path, &file.relative)?;
            if &observed_link != expected {
                return Err(CacheRejection::at_path(
                    "symlink-input-changed-during-fingerprint",
                    &file.relative,
                ));
            }
            if capture_witness {
                witness_files.insert(
                    file.relative.clone(),
                    PreflightFileWitness {
                        sha256: Sha256::digest(&bytes).into(),
                        length: file.length,
                        stamp: None,
                        is_symlink: true,
                    },
                );
            }
            symlink_proofs.push(SymlinkProof {
                relative: file.relative.clone(),
                observation: observed_link,
                content_digest: digest_bytes("symlink-target-content-v1", &bytes),
            });
        } else if capture_witness {
            let stamp = file.before_stamp.filter(|stamp| {
                file_stamp_from_metadata(&observed, RACY_STAMP_WINDOW) == Some(*stamp)
            });
            go_embed::remember_source(&file.relative, stamp, &bytes);
            witness_files.insert(
                file.relative.clone(),
                PreflightFileWitness {
                    sha256: Sha256::digest(&bytes).into(),
                    length: file.length,
                    stamp,
                    is_symlink: false,
                },
            );
        }
    }
    let go_dependency_witness = compute_go_dependency_witness(&root, &witness_paths);
    let declarations = crate::web_declarations::fingerprint(&root, &witness_paths)
        .map_err(|_| CacheRejection::new("external-declaration-witness-unavailable"))?;
    all.update(declarations.as_bytes());
    manifests.update(declarations.as_bytes());
    let all_digest = finish_digest(all);
    let manifests_digest = finish_digest(manifests);
    let witness = capture_witness.then(|| PreflightInventorySnapshot {
        paths: inventory_paths.to_vec(),
        non_store_paths: witness_paths,
        files: witness_files,
        declarations,
        has_symlinks,
        all_digest: all_digest.clone(),
    });
    Ok(InventoryFingerprints {
        all: all_digest,
        manifests: manifests_digest,
        generated: finish_digest(generated),
        go_dependency_witness,
        symlink_proofs,
        witness,
    })
}

/// The paths and content hashes of the repository inputs as they are now, or
/// `None` when the cache does not cover the repository.
pub(crate) fn capture_input_witness(
    root: &Path,
    store_path: Option<&Path>,
) -> Option<PreflightInventorySnapshot> {
    fingerprint_inventory_inner(root, store_path, None, true)
        .ok()?
        .witness
}

/// Fast verification of repository inputs against a preflight witness for
/// per-unit checkpoint writes. Quiet regular files whose `(dev, ino, size,
/// mtime, ctime)` stamp still matches are verified via metadata only; files
/// modified within `RACY_STAMP_WINDOW` or with changed stamps are verified by
/// content hash. Falls back to full [`fingerprint_scan_inputs`] whenever
/// symlinks are present.
pub(crate) fn verify_inputs_against_preflight_witness(
    root: &Path,
    store_path: Option<&Path>,
    witness: &PreflightInventorySnapshot,
) -> bool {
    if witness.has_symlinks {
        return fingerprint_scan_inputs(root, store_path)
            .is_ok_and(|digest| digest == witness.all_digest);
    }
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    if !root.is_dir() {
        return false;
    }
    let store_matcher = StoreArtifactMatcher::new(store_path.map(|path| {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        fs::canonicalize(&candidate).unwrap_or(candidate)
    }));
    let Ok(inventory) = build_repository_file_inventory(&root) else {
        return false;
    };
    let mut non_store_paths = Vec::with_capacity(inventory.paths.len());
    for relative in &inventory.paths {
        let path = root.join(relative);
        if store_matcher
            .as_ref()
            .is_some_and(|matcher| matcher.matches(&path))
        {
            continue;
        }
        non_store_paths.push(relative.as_str());
    }
    if non_store_paths.len() != witness.non_store_paths.len()
        || non_store_paths
            .iter()
            .zip(&witness.non_store_paths)
            .any(|(left, right)| *left != right.as_str())
    {
        return false;
    }
    let Ok(declarations) = crate::web_declarations::fingerprint(&root, &non_store_paths) else {
        return false;
    };
    if declarations != witness.declarations {
        return false;
    }
    let verify_slice = |slice: &[&str]| -> bool {
        let mut buffer = vec![0_u8; 64 * 1024];
        for relative in slice {
            let path = root.join(relative);
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                return false;
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return false;
            }
            if relative.rsplit('/').next() == Some(".depgraph.toml") {
                continue;
            }
            let Some(expected) = witness.files.get(*relative) else {
                return false;
            };
            if metadata.len() != expected.length {
                return false;
            }
            if let Some(expected_stamp) = expected.stamp
                && file_stamp_from_metadata(&metadata, RACY_STAMP_WINDOW) == Some(expected_stamp)
            {
                continue;
            }
            let Ok(mut file) = fs::File::open(&path) else {
                return false;
            };
            let mut hasher = Sha256::new();
            let mut read_total = 0_u64;
            loop {
                let Ok(count) = file.read(&mut buffer) else {
                    return false;
                };
                if count == 0 {
                    break;
                }
                read_total += count as u64;
                if read_total > expected.length {
                    return false;
                }
                hasher.update(&buffer[..count]);
            }
            if read_total != expected.length {
                return false;
            }
            let digest: [u8; 32] = hasher.finalize().into();
            if digest != expected.sha256 {
                return false;
            }
            let Ok(observed) = fs::metadata(&path) else {
                return false;
            };
            if !observed.is_file() || observed.len() != expected.length {
                return false;
            }
        }
        true
    };
    let threads = parallel_hash_threads(non_store_paths.len());
    if threads <= 1 {
        return verify_slice(&non_store_paths);
    }
    let chunk_size = non_store_paths.len().div_ceil(threads);
    thread::scope(|scope| {
        let handles = non_store_paths
            .chunks(chunk_size)
            .map(|chunk| scope.spawn(|| verify_slice(chunk)))
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .all(|handle| handle.join().unwrap_or(false))
    })
}

/// Fingerprints every file selected by the repository inventory without the
/// cache-specific file-size and aggregate-byte limits.  This is used as an
/// input-consistency proof for scans that are explicitly running without the
/// persistent cache, and as a fallback when the bounded cache fingerprint is
/// ineligible for a large repository.  The digest format for ordinary files
/// intentionally matches the `file_content` dimension produced by
/// `fingerprint_inventory` so a bounded proof can be reused when available.
pub(crate) fn fingerprint_scan_inputs(
    root: &Path,
    store_path: Option<&Path>,
) -> Result<String, CacheRejection> {
    let root = root
        .canonicalize()
        .map_err(|_| CacheRejection::new("inventory-unavailable"))?;
    if !root.is_dir() {
        return Err(CacheRejection::new("inventory-unavailable"));
    }
    let store_matcher = StoreArtifactMatcher::new(store_path.map(|path| {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        fs::canonicalize(&candidate).unwrap_or(candidate)
    }));
    let inventory = build_repository_file_inventory(&root)
        .map_err(|_| CacheRejection::new("inventory-unavailable"))?;
    let mut files = Vec::with_capacity(inventory.paths.len());
    let declarations = crate::web_declarations::fingerprint(&root, &inventory.paths)
        .map_err(|_| CacheRejection::new("external-declaration-witness-unavailable"))?;
    for relative in inventory.paths {
        let path = root.join(&relative);
        if store_matcher
            .as_ref()
            .is_some_and(|matcher| matcher.matches(&path))
        {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|_| CacheRejection::at_path("inventory-unavailable", &relative))?;
        let (content_path, length, symlink) = if metadata.file_type().is_symlink() {
            let observation = observe_confined_symlink(&root, &path, &relative)?;
            (
                observation.canonical_target.clone(),
                observation.length,
                Some(observation),
            )
        } else if metadata.is_file() {
            (path, metadata.len(), None)
        } else {
            return Err(CacheRejection::at_path(
                "unsupported-filesystem-entry",
                &relative,
            ));
        };
        files.push(InventoryFile {
            relative,
            path: content_path,
            length,
            manifest: false,
            generated: false,
            symlink,
            before_stamp: None,
        });
    }
    files.sort_by(|left, right| left.relative.cmp(&right.relative));

    let mut hasher = Sha256::new();
    hasher.update(b"depgraph-cache-inventory-v1\0");
    let mut stream_buffer = Vec::new();
    let mut index = 0;
    while index < files.len() {
        let can_batch = files.len() >= PARALLEL_HASH_MIN_FILES
            && files[index].symlink.is_none()
            && files[index].length <= PARALLEL_HASH_MAX_FILE_BYTES
            && files[index].relative.rsplit('/').next() != Some(".depgraph.toml");
        if can_batch {
            let start = index;
            let mut batch_bytes = 0_u64;
            while index < files.len()
                && index - start < PARALLEL_HASH_BATCH_FILES
                && files[index].symlink.is_none()
                && files[index].length <= PARALLEL_HASH_MAX_FILE_BYTES
                && files[index].relative.rsplit('/').next() != Some(".depgraph.toml")
                && (index == start
                    || batch_bytes + files[index].length <= PARALLEL_HASH_BATCH_BYTES)
            {
                batch_bytes += files[index].length;
                index += 1;
            }
            let batch = &files[start..index];
            let outcomes = read_regular_batch_parallel(batch, false);
            for (file, outcome) in batch.iter().zip(outcomes) {
                let VerifiedRegularFile { bytes, .. } = outcome?;
                update_entry_digest(&mut hasher, &file.relative, &bytes);
            }
            continue;
        }
        let file = &files[index];
        index += 1;
        if file.relative.rsplit('/').next() == Some(".depgraph.toml") {
            continue;
        }
        if stream_buffer.is_empty() {
            stream_buffer.resize(64 * 1024, 0);
        }
        stream_inventory_entry_digest(&mut hasher, &root, file, &mut stream_buffer)?;
    }
    hasher.update(declarations.as_bytes());
    Ok(finish_digest(hasher))
}

fn stream_inventory_entry_digest(
    hasher: &mut Sha256,
    root: &Path,
    file: &InventoryFile,
    buffer: &mut [u8],
) -> Result<(), CacheRejection> {
    if let Some(symlink) = &file.symlink {
        hasher.update(b"symlink\0");
        hasher.update((file.relative.len() as u64).to_be_bytes());
        hasher.update(file.relative.as_bytes());
        hasher.update((symlink.cache_identity.len() as u64).to_be_bytes());
        hasher.update(symlink.cache_identity.as_bytes());
        stream_file_content(hasher, &file.path, file.length, &file.relative, buffer)?;
        let link_path = root.join(&file.relative);
        let observed = observe_confined_symlink(root, &link_path, &file.relative)?;
        if &observed != symlink {
            return Err(CacheRejection::at_path(
                "symlink-input-changed-during-fingerprint",
                &file.relative,
            ));
        }
    } else {
        hasher.update((file.relative.len() as u64).to_be_bytes());
        hasher.update(file.relative.as_bytes());
        stream_file_content(hasher, &file.path, file.length, &file.relative, buffer)?;
        let observed = fs::metadata(&file.path)
            .map_err(|_| CacheRejection::at_path("inventory-read-failed", &file.relative))?;
        if !observed.is_file() || observed.len() != file.length {
            return Err(CacheRejection::at_path(
                "input-changed-during-fingerprint",
                &file.relative,
            ));
        }
    }
    Ok(())
}

fn stream_file_content(
    hasher: &mut Sha256,
    path: &Path,
    length: u64,
    relative: &str,
    buffer: &mut [u8],
) -> Result<(), CacheRejection> {
    hasher.update(length.to_be_bytes());
    let mut file = fs::File::open(path)
        .map_err(|_| CacheRejection::at_path("inventory-read-failed", relative))?;
    let mut remaining = length;
    while remaining > 0 {
        let to_read = remaining.min(buffer.len() as u64) as usize;
        let count = file
            .read(&mut buffer[..to_read])
            .map_err(|_| CacheRejection::at_path("inventory-read-failed", relative))?;
        if count == 0 {
            return Err(CacheRejection::at_path(
                "input-changed-during-fingerprint",
                relative,
            ));
        }
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    Ok(())
}

fn observe_confined_symlink(
    root: &Path,
    link_path: &Path,
    relative: &str,
) -> Result<SymlinkObservation, CacheRejection> {
    let metadata = fs::symlink_metadata(link_path)
        .map_err(|_| CacheRejection::at_path("symlink-input-unavailable", relative))?;
    if !metadata.file_type().is_symlink() {
        return Err(CacheRejection::at_path("symlink-input-changed", relative));
    }
    let target = fs::read_link(link_path)
        .map_err(|_| CacheRejection::at_path("symlink-target-unavailable", relative))?;
    let link_target = target
        .to_str()
        .ok_or_else(|| CacheRejection::at_path("symlink-target-not-utf8", relative))?
        .to_owned();
    let unresolved = if target.is_absolute() {
        target
    } else {
        link_path.parent().unwrap_or(root).join(target)
    };
    let canonical_target = unresolved.canonicalize().map_err(|error| {
        CacheRejection::at_path(symlink_resolution_error_reason(&error), relative)
    })?;
    if !canonical_target.starts_with(root) {
        return Err(CacheRejection::at_path(
            "symlink-target-outside-root",
            relative,
        ));
    }
    let target_metadata = fs::metadata(&canonical_target)
        .map_err(|_| CacheRejection::at_path("symlink-target-unavailable", relative))?;
    if !target_metadata.is_file() {
        return Err(CacheRejection::at_path("symlink-target-not-file", relative));
    }
    let cache_identity = if Path::new(&link_target).is_absolute() {
        let relative_target = canonical_target
            .strip_prefix(root)
            .expect("confined symlink target must be beneath its root")
            .to_str()
            .ok_or_else(|| CacheRejection::at_path("symlink-target-not-utf8", relative))?
            .replace('\\', "/");
        format!("root:/{relative_target}")
    } else {
        format!("relative:{link_target}")
    };
    Ok(SymlinkObservation {
        link_target,
        cache_identity,
        canonical_target,
        length: target_metadata.len(),
    })
}

fn symlink_resolution_error_reason(error: &std::io::Error) -> &'static str {
    if error.kind() == std::io::ErrorKind::NotFound {
        "dangling-symlink"
    } else if is_symlink_loop_error(error) {
        "symlink-loop"
    } else {
        "symlink-target-unavailable"
    }
}

fn is_symlink_loop_error(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(windows)]
    {
        error.raw_os_error()
            == Some(windows_sys::Win32::Foundation::ERROR_CANT_RESOLVE_FILENAME as i32)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn validate_symlink_proof(root: &Path, proof: &SymlinkProof) -> Result<(), CacheRejection> {
    let root = root
        .canonicalize()
        .map_err(|_| CacheRejection::new("inventory-unavailable"))?;
    let link_path = root.join(&proof.relative);
    let before = observe_confined_symlink(&root, &link_path, &proof.relative)?;
    if before != proof.observation {
        return Err(CacheRejection::at_path(
            "symlink-input-changed-before-cache-hit-promotion",
            &proof.relative,
        ));
    }
    let bytes = fs::read(&before.canonical_target)
        .map_err(|_| CacheRejection::at_path("symlink-target-unavailable", &proof.relative))?;
    if bytes.len() as u64 != before.length
        || digest_bytes("symlink-target-content-v1", &bytes) != proof.content_digest
    {
        return Err(CacheRejection::at_path(
            "symlink-input-changed-before-cache-hit-promotion",
            &proof.relative,
        ));
    }
    let after = observe_confined_symlink(&root, &link_path, &proof.relative)?;
    if after != before {
        return Err(CacheRejection::at_path(
            "symlink-input-changed-before-cache-hit-promotion",
            &proof.relative,
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn fingerprint_adapters(workers: &[(AdapterKind, WorkerSpec)]) -> Result<String, ()> {
    fingerprint_adapters_with(&ToolFingerprintMemo::disabled(), workers)
}

/// [`fingerprint_adapters`] reusing the artifact digests `memo` observed for
/// unchanged worker artifacts.
pub(crate) fn fingerprint_adapters_with(
    memo: &ToolFingerprintMemo,
    workers: &[(AdapterKind, WorkerSpec)],
) -> Result<String, ()> {
    let mut hasher = Sha256::new();
    hasher.update(b"depgraph-cache-adapters-v1\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0protocol:1.0\0graph:1.0\0");
    for (adapter, spec) in workers {
        hasher.update(adapter.name().as_bytes());
        hasher.update(b"\0");
        let artifact = spec.artifact_path.canonicalize().map_err(|_| ())?;
        hasher.update(memo.artifact_digest(&artifact)?.digest);
        hasher.update(b"\0");
        hasher.update(
            spec.expected_version
                .as_deref()
                .unwrap_or("development")
                .as_bytes(),
        );
        hasher.update(b"\0");
        hasher.update(
            spec.runtime_requirement
                .as_deref()
                .unwrap_or("native")
                .as_bytes(),
        );
        hasher.update(b"\0");
        hasher.update([u8::from(spec.release_attested)]);
    }
    Ok(finish_digest(hasher))
}

#[cfg(test)]
pub(crate) fn fingerprint_toolchains(
    root: &Path,
    workers: &[(AdapterKind, WorkerSpec)],
) -> Result<String, ()> {
    fingerprint_toolchains_with(
        &ToolFingerprintMemo::disabled(),
        root,
        workers,
        ToolOutputCheck::Rerun,
    )
}

/// [`fingerprint_toolchains`] reusing the tool artifact digests `memo`
/// observed and, under [`ToolOutputCheck::Memoized`], the version probe
/// outputs of unchanged tool artifacts.
pub(crate) fn fingerprint_toolchains_with(
    memo: &ToolFingerprintMemo,
    root: &Path,
    workers: &[(AdapterKind, WorkerSpec)],
    check: ToolOutputCheck,
) -> Result<String, ()> {
    let mut identities = BTreeMap::new();
    for (adapter, _) in workers {
        match adapter {
            AdapterKind::Rust => {
                let (selection, rustc, cargo) =
                    verified_rust_toolchain_identities(memo, root, check)?;
                identities.insert("rust-toolchain-selection", selection);
                identities.insert("rustc", rustc);
                identities.insert("cargo", cargo);
            }
            AdapterKind::Go => {
                identities.insert("go", tool_identity(memo, root, "go", &["version"], check)?);
                identities.insert("go-extra-sources", go_source_fingerprint(root, check)?);
            }
            AdapterKind::Web => {
                identities.insert(
                    "node",
                    tool_identity(memo, root, "node", &["--version"], check)?,
                );
                identities.insert("web-repository", web_repository_fingerprint(root)?);
            }
        }
    }
    Ok(digest_serialized("toolchain-framework-v1", &identities))
}

// 再利用の判定はスキャン内で共有し、書き込みと公開の前には読み直す。
fn go_source_fingerprint(root: &Path, check: ToolOutputCheck) -> Result<String, ()> {
    let compute = || {
        let root = &root.canonicalize().map_err(|_| ())?;
        let inventory = build_repository_file_inventory(root).map_err(|_| ())?.paths;
        let paths =
            supplemental_go_sources(root, &inventory, &is_explicitly_excluded).map_err(|_| ())?;
        if paths.len() > CACHE_MAX_FILES {
            return Err(());
        }
        let mut directives = EmbedDirectives::default();
        for relative in &inventory {
            directives.read_source(root, relative).map_err(|_| ())?;
        }
        let mut remaining = CACHE_MAX_TOTAL_BYTES;
        let mut sources = Vec::with_capacity(paths.len());
        for relative in paths {
            let bytes = depgraph_protocol::read_bounded_repository_file(
                root,
                Path::new(&relative),
                remaining.min(CACHE_MAX_FILE_BYTES) as usize,
            )
            .map_err(|_| ())?;
            remaining = remaining.checked_sub(bytes.len() as u64).ok_or(())?;
            directives.add_source(&relative, &bytes).map_err(|_| ())?;
            sources.push((relative, digest_bytes("go-source-v1", &bytes)));
        }
        let embeds = go_embed_fingerprints(root, &inventory, &directives, remaining)?;
        Ok(digest_serialized("go-extra-sources-v2", &(sources, embeds)))
    };
    if check == ToolOutputCheck::Memoized
        && let Ok(result) = crate::repository_inventory::SCAN_FILTER
            .try_with(|filter| filter.go_source_digest.get_or_init(compute).clone())
    {
        return result;
    }
    compute()
}

// 一覧にあるデータは file_content のキーで検出済みなので、残りだけを読む。
fn go_embed_fingerprints(
    root: &Path,
    inventory: &[String],
    directives: &EmbedDirectives,
    mut remaining: u64,
) -> Result<Vec<(String, String)>, ()> {
    let store = crate::repository_inventory::SCAN_FILTER
        .try_with(|filter| filter.store_path.clone())
        .ok()
        .flatten()
        .and_then(|path| path.canonicalize().ok());
    let matches = directives.resolve(root).map_err(|_| ())?;
    if matches.unrepresentable {
        return Err(());
    }
    let mut embeds = Vec::new();
    for (path, kind) in matches.inputs {
        let identity = if kind == EmbedInput::Directory {
            "directory".to_owned()
        } else {
            // 一覧で表せない名前はワーカーに除外を伝えられず、グラフにも残る。
            let name = go_embed::inventory_name(&path);
            if name.as_deref().is_some_and(is_explicitly_excluded) {
                continue;
            }
            // Store の大きさはスキャン自体が変える。グラフには入るためキーからは外せず、
            // 一定にもならないので、キャッシュを使わない。
            if let Some(store) = &store
                && root
                    .join(&path)
                    .canonicalize()
                    .is_ok_and(|path| is_store_artifact(store, &path))
            {
                return Err(());
            }
            if name.is_some_and(|name| inventory.binary_search(&name).is_ok()) {
                continue;
            }
            if kind == EmbedInput::Other {
                "other".to_owned()
            } else {
                go_embed_file_identity(root, &path, &mut remaining)?
            }
        };
        if embeds.len() >= CACHE_MAX_FILES {
            return Err(());
        }
        let path = digest_bytes("go-embed-path-v1", path.as_os_str().as_encoded_bytes());
        embeds.push((path, identity));
    }
    Ok(embeds)
}

// Store の名前に接尾辞を付けて隣に置かれるファイル。名前の先頭が同じだけの
// データを漏らさないよう、名前全体が一致するものだけを対象にする。
// store_gc の所有ファイルの一覧と同じ接尾辞を使う。
fn is_store_artifact(store: &Path, path: &Path) -> bool {
    const SUFFIXES: [&str; 14] = [
        "",
        "-wal",
        "-shm",
        "-journal",
        ".writer-lock",
        ".daemon-lock",
        ".daemon-stop",
        ".daemon-stop.lock",
        ".daemon-status.json",
        ".operations.sqlite",
        ".operations.sqlite-wal",
        ".operations.sqlite-shm",
        ".operations.sqlite-journal",
        ".operations.sqlite.runner-purge-lock",
    ];
    const TEMPORARY_PREFIXES: [&str; 2] = [".daemon-status.json.tmp-", ".daemon-stop.tmp-"];

    // デーモンは `<プロセス ID>-<UUID v4>` を付ける。書き戻して同じ表記かも確かめる。
    fn is_temporary_id(id: &str) -> bool {
        id.split_once('-').is_some_and(|(process, unique)| {
            process
                .parse::<u32>()
                .is_ok_and(|parsed| parsed != 0 && parsed.to_string() == process)
                && uuid::Uuid::parse_str(unique).is_ok_and(|parsed| {
                    parsed.get_version_num() == 4
                        && parsed.get_variant() == uuid::Variant::RFC4122
                        && parsed.to_string() == unique
                })
        })
    }

    let (Some(name), Some(store_name)) = (path.file_name(), store.file_name()) else {
        return false;
    };
    path.parent() == store.parent()
        && name
            .as_encoded_bytes()
            .strip_prefix(store_name.as_encoded_bytes())
            .and_then(|suffix| std::str::from_utf8(suffix).ok())
            .is_some_and(|suffix| {
                SUFFIXES.contains(&suffix)
                    || TEMPORARY_PREFIXES
                        .iter()
                        .filter_map(|prefix| suffix.strip_prefix(prefix))
                        .any(is_temporary_id)
            })
}

fn go_embed_file_identity(root: &Path, path: &Path, remaining: &mut u64) -> Result<String, ()> {
    // 権限がないファイルもグラフには入る。内容の代わりに、読めないことを入力にする。
    let denied = |error: io::Error| {
        (error.kind() == io::ErrorKind::PermissionDenied)
            .then_some(())
            .ok_or(())
    };
    let canonical = match root.join(path).canonicalize() {
        Ok(canonical) => canonical,
        Err(error) => return denied(error).map(|()| "unreadable".to_owned()),
    };
    if !go_embed::is_readable_target(root, &canonical) {
        return Err(());
    }
    let confined = canonical.strip_prefix(root).map_err(|_| ())?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|_| ())?;
    // 残りの上限は読み取り側にも渡し、確認した後に増えたファイルにも適用する。
    let limit = (*remaining).min(CACHE_MAX_FILE_BYTES);
    *remaining = remaining.checked_sub(metadata.len()).ok_or(())?;
    let stamp = file_stamp_from_metadata(&metadata, RACY_STAMP_WINDOW);
    go_embed::memoized_digest(&canonical, stamp, || {
        match depgraph_protocol::read_bounded_repository_file(root, confined, limit as usize) {
            Ok(bytes) => Ok(digest_bytes("go-embed-data-v1", &bytes)),
            Err(_) => match fs::File::open(&canonical) {
                Ok(_) => Err(()),
                Err(error) => denied(error).map(|()| format!("unreadable:{}", metadata.len())),
            },
        }
    })
}

// Web の workspace.ts は一覧外の .git/config からノードと辺の ID を決める。
// URL の抽出規則を二重実装せず、実行キーとスナップショットの両方に入力の
// ダイジェストだけを含める。設定がない場合も修正前のキーとは区別する。
fn web_repository_fingerprint(root: &Path) -> Result<String, ()> {
    let config = git_file_fingerprint(root, ".git/config", "config")?;
    if !uses_branch_lockfiles(root) {
        return Ok(config);
    }
    // ブランチごとの lockfile を使うリポジトリだけ、いまのブランチも入力にする。
    // ほかのリポジトリで、ブランチを変えるたびに解析をやり直さないようにする。
    let head = git_file_fingerprint(root, ".git/HEAD", "head")?;
    Ok(format!("{config}:{head}"))
}

/// Whether the setting may be there. The worker follows links, so a file that cannot be read here counts.
fn uses_branch_lockfiles(root: &Path) -> bool {
    ["pnpm-workspace.yaml", "pnpm-workspace.yml"]
        .iter()
        .filter(|name| fs::symlink_metadata(root.join(name)).is_ok())
        .any(|name| {
            depgraph_protocol::read_bounded_repository_file(
                root,
                Path::new(name),
                CACHE_MAX_FILE_BYTES as usize,
            )
            .map_or(true, |bytes| {
                String::from_utf8_lossy(&bytes).contains("gitBranchLockfile")
            })
        })
}

fn git_file_fingerprint(root: &Path, file: &str, label: &str) -> Result<String, ()> {
    let file = Path::new(file);
    match fs::symlink_metadata(root.join(file)) {
        Ok(_) => {
            let bytes = depgraph_protocol::read_bounded_repository_file(
                root,
                file,
                CACHE_MAX_FILE_BYTES as usize,
            )
            .map_err(|_| ())?;
            Ok(digest_bytes(&format!("web-git-{label}-v1"), &bytes))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(format!("no-git-{label}"))
        }
        Err(_) => Err(()),
    }
}

fn tool_identity(
    memo: &ToolFingerprintMemo,
    root: &Path,
    name: &str,
    arguments: &[&str],
    check: ToolOutputCheck,
) -> Result<String, ()> {
    let program = resolve_safe_executable(name, root).map_err(|_| ())?;
    tool_identity_at(memo, root, name, &program, arguments, check).map(|(identity, _)| identity)
}

fn tool_identity_at(
    memo: &ToolFingerprintMemo,
    root: &Path,
    name: &str,
    program: &Path,
    arguments: &[&str],
    check: ToolOutputCheck,
) -> Result<(String, Vec<u8>), ()> {
    let artifact = program.canonicalize().map_err(|_| ())?;
    let key = ToolKey {
        artifact,
        program: program.to_owned(),
        name: name.to_owned(),
        arguments: arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect(),
    };
    if check == ToolOutputCheck::Memoized
        && let Some(probe) = memo.tool_probe(&key)
    {
        return Ok(probe);
    }
    let observation = memo.artifact_digest(&key.artifact)?;
    memo.record_tool_run();
    let mut command = Command::new(program);
    command.args(arguments).env_clear();
    copy_safe_tool_environment(&mut command, root)?;
    let output = bounded_cache_tool_output(command, CACHE_TOOL_TIMEOUT, CACHE_TOOL_OUTPUT_LIMIT)?;
    if !output.status.success()
        || output.stdout.len() > 64 * 1024
        || output.stderr.len() > 64 * 1024
    {
        return Err(());
    }
    // The artifact must still hold the bytes that were hashed after the
    // probe ran; otherwise the output may describe a different tool.
    if !memo.artifact_unchanged(&key.artifact, &observation) {
        return Err(());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"depgraph-cache-tool-v1\0");
    hasher.update(name.as_bytes());
    hasher.update(b"\0");
    hasher.update(observation.digest);
    hasher.update(b"\0");
    hasher.update(&output.stdout);
    hasher.update(b"\0");
    hasher.update(&output.stderr);
    let identity = finish_digest(hasher);
    if let Some(stamp) = observation.stamp {
        memo.remember_tool_probe(
            key,
            ToolProbe {
                stamp,
                identity: identity.clone(),
                stdout: output.stdout.clone(),
            },
        );
    }
    Ok((identity, output.stdout))
}

fn verified_rust_toolchain_identities(
    memo: &ToolFingerprintMemo,
    root: &Path,
    check: ToolOutputCheck,
) -> Result<(String, String, String), ()> {
    if let Ok((rustc, cargo)) = rustup_baseline_pair(root)
        && let Ok((rustc_identity, rustc_output, cargo_identity, cargo_output)) =
            paired_rust_tool_identities(memo, root, &rustc, &cargo, check)
        && verified_rust_version(&rustc_output, RUSTC_BASELINE_COMMIT)
        && verified_rust_version(&cargo_output, CARGO_BASELINE_COMMIT)
        && version_field(&rustc_output, "host") == version_field(&cargo_output, "host")
        && rustup_pair_matches_attested_host(root, &rustc, &rustc_output)
    {
        return Ok((
            "installed-verified-baseline".to_owned(),
            rustc_identity,
            cargo_identity,
        ));
    }

    let rustc = resolve_safe_executable("rustc", root).map_err(|_| ())?;
    let cargo = resolve_safe_executable("cargo", root).map_err(|_| ())?;
    let (rustc_identity, rustc_output, cargo_identity, cargo_output) =
        paired_rust_tool_identities(memo, root, &rustc, &cargo, check)?;
    if !verified_rust_version(&rustc_output, RUSTC_BASELINE_COMMIT)
        || !verified_rust_version(&cargo_output, CARGO_BASELINE_COMMIT)
        || version_field(&rustc_output, "host") != version_field(&cargo_output, "host")
    {
        return Err(());
    }
    Ok(("host-default".to_owned(), rustc_identity, cargo_identity))
}

fn paired_rust_tool_identities(
    memo: &ToolFingerprintMemo,
    root: &Path,
    rustc: &Path,
    cargo: &Path,
    check: ToolOutputCheck,
) -> Result<(String, Vec<u8>, String, Vec<u8>), ()> {
    let arguments = ["--version", "--verbose"];
    thread::scope(|scope| {
        let rustc_task =
            scope.spawn(|| tool_identity_at(memo, root, "rustc", rustc, &arguments, check));
        let cargo_result = tool_identity_at(memo, root, "cargo", cargo, &arguments, check)?;
        let rustc_result = rustc_task.join().map_err(|_| ())??;
        Ok((
            rustc_result.0,
            rustc_result.1,
            cargo_result.0,
            cargo_result.1,
        ))
    })
}

fn rustup_pair_matches_attested_host(root: &Path, rustc: &Path, output: &[u8]) -> bool {
    let Some(rustup_home) = safe_rustup_home(root) else {
        return false;
    };
    let Some(host) = version_field(output, "host") else {
        return false;
    };
    rustup_toolchain_root(rustc, &rustup_home)
        .ok()
        .and_then(|path| path.file_name().map(ToOwned::to_owned))
        .is_some_and(|name| name.to_string_lossy() == format!("{RUST_TOOLCHAIN_BASELINE}-{host}"))
}

fn rustup_baseline_pair(root: &Path) -> Result<(PathBuf, PathBuf), ()> {
    let rustup = resolve_safe_executable("rustup", root).map_err(|_| ())?;
    let rustup_home = safe_rustup_home(root).ok_or(())?;
    let (rustc, cargo) = thread::scope(|scope| {
        let rustc_task = scope.spawn(|| rustup_which(root, &rustup, &rustup_home, "rustc"));
        let cargo = rustup_which(root, &rustup, &rustup_home, "cargo")?;
        let rustc = rustc_task.join().map_err(|_| ())??;
        Ok::<_, ()>((rustc, cargo))
    })?;
    if rustup_toolchain_root(&rustc, &rustup_home)? != rustup_toolchain_root(&cargo, &rustup_home)?
    {
        return Err(());
    }
    Ok((rustc, cargo))
}

fn safe_rustup_home(root: &Path) -> Option<PathBuf> {
    std::env::var_os("RUSTUP_HOME")
        .as_deref()
        .and_then(|value| safe_external_directory_for_cache(root, value))
        .or_else(|| {
            ["HOME", "USERPROFILE"].into_iter().find_map(|key| {
                std::env::var_os(key)
                    .map(PathBuf::from)
                    .map(|home| home.join(".rustup"))
                    .filter(|path| path.is_dir())
                    .and_then(|path| safe_external_directory_for_cache(root, path.as_os_str()))
            })
        })
}

fn safe_external_directory_for_cache(root: &Path, value: &std::ffi::OsStr) -> Option<PathBuf> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    (canonical.is_dir() && !canonical.starts_with(root)).then_some(canonical)
}

fn rustup_which(root: &Path, rustup: &Path, rustup_home: &Path, tool: &str) -> Result<PathBuf, ()> {
    let mut command = Command::new(rustup);
    command
        .args(["which", "--toolchain", RUST_TOOLCHAIN_BASELINE, tool])
        .env_clear();
    copy_safe_tool_environment(&mut command, root)?;
    command
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("RUSTUP_HOME", rustup_home);
    let output = bounded_cache_tool_output(command, CACHE_TOOL_TIMEOUT, CACHE_TOOL_OUTPUT_LIMIT)?;
    if !output.status.success() {
        return Err(());
    }
    let stdout = std::str::from_utf8(&output.stdout).map_err(|_| ())?;
    let mut lines = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let path = PathBuf::from(lines.next().ok_or(())?);
    if lines.next().is_some() || !path.is_absolute() {
        return Err(());
    }
    let metadata = fs::symlink_metadata(&path).map_err(|_| ())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(());
    }
    let path = path.canonicalize().map_err(|_| ())?;
    rustup_toolchain_root(&path, rustup_home)?;
    Ok(path)
}

fn rustup_toolchain_root(tool: &Path, rustup_home: &Path) -> Result<PathBuf, ()> {
    let toolchains = rustup_home
        .join("toolchains")
        .canonicalize()
        .map_err(|_| ())?;
    let relative = tool.strip_prefix(&toolchains).map_err(|_| ())?;
    let mut components = relative.components();
    let toolchain = components.next().ok_or(())?;
    let bin = components.next().ok_or(())?;
    let executable = components.next().ok_or(())?;
    if components.next().is_some() || bin.as_os_str() != "bin" || executable.as_os_str().is_empty()
    {
        return Err(());
    }
    Ok(toolchains.join(toolchain.as_os_str()))
}

fn verified_rust_version(output: &[u8], expected_commit: &str) -> bool {
    version_field(output, "release") == Some(RUST_TOOLCHAIN_BASELINE)
        && version_field(output, "commit-hash") == Some(expected_commit)
        && version_field(output, "host").is_some_and(|host| !host.is_empty())
}

fn version_field<'a>(output: &'a [u8], key: &str) -> Option<&'a str> {
    std::str::from_utf8(output).ok()?.lines().find_map(|line| {
        let (candidate, value) = line.split_once(':')?;
        (candidate.trim() == key).then(|| value.trim())
    })
}

enum CacheToolStream {
    Stdout(io::Result<Vec<u8>>),
    Stderr(io::Result<Vec<u8>>),
}

struct CacheToolProcessTree {
    #[cfg(unix)]
    process_group: i32,
    #[cfg(windows)]
    job: usize,
}

impl CacheToolProcessTree {
    fn attach(child: &Child) -> Result<Self, ()> {
        #[cfg(unix)]
        {
            let process_group = i32::try_from(child.id()).map_err(|_| ())?;
            Ok(Self { process_group })
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle as _;
            use windows_sys::Win32::{
                Foundation::CloseHandle,
                System::JobObjects::{
                    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                    SetInformationJobObject,
                },
            };

            let process_handle = child.as_raw_handle();
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(());
            }
            let configured = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            };
            let assigned = configured != 0
                && unsafe { AssignProcessToJobObject(job, process_handle.cast()) } != 0;
            if !assigned {
                unsafe {
                    CloseHandle(job);
                }
                return Err(());
            }
            Ok(Self { job: job as usize })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = child;
            Ok(Self {})
        }
    }

    fn terminate(&self) {
        #[cfg(unix)]
        unsafe {
            libc::kill(-self.process_group, libc::SIGKILL);
        }
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.job as _, 1);
        }
    }
}

impl Drop for CacheToolProcessTree {
    fn drop(&mut self) {
        self.terminate();
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.job as _);
        }
    }
}

fn bounded_cache_tool_output(
    mut command: Command,
    timeout: Duration,
    limit: usize,
) -> Result<Output, ()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| ())?;
    let process_tree = CacheToolProcessTree::attach(&child).inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;
    let Some(stdout) = child.stdout.take() else {
        process_tree.terminate();
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    };
    let Some(stderr) = child.stderr.take() else {
        process_tree.terminate();
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    };
    let (sender, receiver) = mpsc::channel();
    let stdout_sender = sender.clone();
    thread::spawn(move || {
        let _ = stdout_sender.send(CacheToolStream::Stdout(read_cache_tool_stream(
            stdout, limit,
        )));
    });
    thread::spawn(move || {
        let _ = sender.send(CacheToolStream::Stderr(read_cache_tool_stream(
            stderr, limit,
        )));
    });

    let deadline = Instant::now() + timeout;
    let result = (|| {
        let mut status: Option<ExitStatus> = None;
        let mut stdout = None;
        let mut stderr = None;
        let mut poll_ms = 1_u64;
        loop {
            if status.is_none() {
                status = child.try_wait().map_err(|_| ())?;
            }
            loop {
                match receiver.try_recv() {
                    Ok(CacheToolStream::Stdout(result)) => {
                        stdout = Some(result.map_err(|_| ())?);
                    }
                    Ok(CacheToolStream::Stderr(result)) => {
                        stderr = Some(result.map_err(|_| ())?);
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        if stdout.is_none() || stderr.is_none() {
                            return Err(());
                        }
                        break;
                    }
                }
            }
            if stdout.as_ref().is_some_and(|bytes| bytes.len() > limit)
                || stderr.as_ref().is_some_and(|bytes| bytes.len() > limit)
            {
                return Err(());
            }
            if let (Some(status), Some(out), Some(err)) = (status, stdout.as_mut(), stderr.as_mut())
            {
                return Ok(Output {
                    status,
                    stdout: std::mem::take(out),
                    stderr: std::mem::take(err),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            let sleep_for =
                Duration::from_millis(poll_ms).min(deadline.saturating_duration_since(now));
            thread::sleep(sleep_for);
            poll_ms = match poll_ms {
                1 => 2,
                2 => 5,
                _ => 10,
            };
        }
    })();

    process_tree.terminate();
    if result.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    result
}

fn read_cache_tool_stream(mut input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn copy_safe_tool_environment(command: &mut Command, root: &Path) -> Result<(), ()> {
    command.env("PATH", sanitized_path(root).map_err(|_| ())?);
    for key in [
        "HOME",
        "USERPROFILE",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SystemRoot",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "GOROOT",
        "GOPATH",
        "GOMODCACHE",
    ] {
        if let Some(value) = std::env::var_os(key)
            && path_outside_root(root, Path::new(&value)).is_some()
        {
            command.env(key, value);
        }
    }
    for key in ["LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    Ok(())
}

fn is_manifest_lock_or_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        "Cargo.toml"
            | "Cargo.lock"
            | "go.mod"
            | "go.sum"
            | "go.work"
            | "go.work.sum"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | ".depgraph.toml"
            | "pyproject.toml"
            | "setup.cfg"
    ) || crate::analysis_plan::is_pnpm_branch_lockfile(name)
        || (name.starts_with("requirements") && name.ends_with(".txt"))
        || name.starts_with("tsconfig")
        || name.starts_with("next.config.")
        || name.starts_with("astro.config.")
        || name.starts_with("vite.config.")
}

fn is_generated_artifact(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower
        .split('/')
        .any(|component| matches!(component, "generated" | "gen" | "codegen" | "artifacts"))
        || lower.contains(".generated.")
        || lower.ends_with(".g.rs")
        || lower.ends_with("routetree.gen.ts")
}

fn update_inventory_entry_digest(hasher: &mut Sha256, file: &InventoryFile, bytes: &[u8]) {
    let Some(symlink) = &file.symlink else {
        update_entry_digest(hasher, &file.relative, bytes);
        return;
    };
    hasher.update(b"symlink\0");
    hasher.update((file.relative.len() as u64).to_be_bytes());
    hasher.update(file.relative.as_bytes());
    hasher.update((symlink.cache_identity.len() as u64).to_be_bytes());
    hasher.update(symlink.cache_identity.as_bytes());
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

pub(crate) fn update_entry_digest(hasher: &mut Sha256, path: &str, bytes: &[u8]) {
    hasher.update((path.len() as u64).to_be_bytes());
    hasher.update(path.as_bytes());
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn digest_serialized(domain: &str, value: &impl Serialize) -> String {
    let bytes = serde_json::to_vec(value).expect("cache identity inputs must serialize");
    digest_bytes(domain, &bytes)
}

fn digest_bytes(domain: &str, bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    finish_digest(hasher)
}

fn finish_digest(hasher: Sha256) -> String {
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_input() -> BuildCacheInput {
        BuildCacheInput {
            base_snapshot_id: "snapshot:base".to_owned(),
            root_in_scan: "apps/app".to_owned(),
            adapter: "rust-build-observer".to_owned(),
            adapter_version: "1.0".to_owned(),
            adapter_artifact_digest: "sha256:adapter".to_owned(),
            command_plan_digest: "sha256:command".to_owned(),
            environment_key_set_digest: "sha256:environment".to_owned(),
            manifest_lock_config_digest: "sha256:controls".to_owned(),
            profile_id: "rust:build".to_owned(),
            protocol_version: "build-supervisor-v1".to_owned(),
            source_root_digest: "sha256:source".to_owned(),
            staging_metadata_digest: "sha256:staging-metadata".to_owned(),
            target: None,
            toolchain_executable_digest: "sha256:cargo".to_owned(),
            toolchain_version: "cargo 1.93.1".to_owned(),
        }
    }

    fn compiler_cache_input() -> CompilerPreciseCacheInput {
        CompilerPreciseCacheInput {
            base_snapshot_id: "snapshot:safe".to_owned(),
            root_in_scan: "apps/app".to_owned(),
            profile_selection_plan_id: "profile-plan:sha256:plan".to_owned(),
            repository_content_digest: "sha256:repository".to_owned(),
            source_root_digest: "sha256:source-closure".to_owned(),
            manifest_lock_config_digest: "sha256:controls".to_owned(),
            staging_metadata_digest: "sha256:metadata".to_owned(),
            cargo_dependency_cache_digest: "sha256:cargo-cache".to_owned(),
            compiler_pack_attestation: CompilerPackAttestation {
                contract_version: COMPILER_PRECISE_CONTRACT_VERSION.to_owned(),
                host: "aarch64-apple-darwin".to_owned(),
                target: "aarch64-apple-darwin".to_owned(),
                manifest_sha256: "1".repeat(64),
                closed_tree_sha256: "2".repeat(64),
                cargo_sha256: "3".repeat(64),
                rustc_sha256: "4".repeat(64),
                wrapper_sha256: "5".repeat(64),
                query_sha256: "6".repeat(64),
            },
            rustc_commit: "commit".to_owned(),
            command_plan_input_digest: "sha256:command".to_owned(),
            host_tool_identity_digest: "sha256:host-tools".to_owned(),
            approved_environment_digest: "sha256:environment".to_owned(),
            engine_digest: "sha256:engine".to_owned(),
            target: "aarch64-apple-darwin".to_owned(),
            contract_identity_digest: "sha256:contracts".to_owned(),
        }
    }

    #[test]
    fn build_cache_key_is_input_only_and_every_admission_dimension_invalidates_it() {
        let input = build_input();
        let original = build_cache_key(&input);
        assert!(!original.dimensions.contains_key("run_id"));
        assert!(!original.dimensions.contains_key("validated_output"));

        let mutations: [fn(&mut BuildCacheInput); 15] = [
            |value| value.base_snapshot_id.push_str("-changed"),
            |value| value.root_in_scan.push_str("-changed"),
            |value| value.adapter.push_str("-changed"),
            |value| value.adapter_version.push_str("-changed"),
            |value| value.adapter_artifact_digest.push_str("-changed"),
            |value| value.command_plan_digest.push_str("-changed"),
            |value| value.environment_key_set_digest.push_str("-changed"),
            |value| value.manifest_lock_config_digest.push_str("-changed"),
            |value| value.profile_id.push_str("-changed"),
            |value| value.protocol_version.push_str("-changed"),
            |value| value.source_root_digest.push_str("-changed"),
            |value| value.staging_metadata_digest.push_str("-changed"),
            |value| value.target = Some("changed-target".to_owned()),
            |value| value.toolchain_executable_digest.push_str("-changed"),
            |value| value.toolchain_version.push_str("-changed"),
        ];
        for mutate in mutations {
            let mut changed = input.clone();
            mutate(&mut changed);
            assert_ne!(build_cache_key(&changed).key, original.key);
        }
    }

    #[test]
    fn scan_cache_fingerprint_invalidates_graphs_when_worker_identity_code_changes() {
        let temporary = tempfile::tempdir().unwrap();
        let worker = temporary.path().join("depgraph-go-worker");
        fs::write(&worker, b"worker-before-node-identity-change").unwrap();
        let workers = vec![(
            AdapterKind::Go,
            WorkerSpec {
                adapter: AdapterKind::Go,
                program: worker.as_os_str().to_owned(),
                leading_args: Vec::new(),
                display: "test Go worker".to_owned(),
                artifact_path: worker.clone(),
                runtime_requirement: None,
                expected_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                release_attested: false,
                attested_rust_sysroot: None,
            },
        )];
        let before = fingerprint_adapters(&workers).unwrap();

        fs::write(&worker, b"worker-after-node-identity-change").unwrap();
        let after = fingerprint_adapters(&workers).unwrap();

        assert_ne!(
            before, after,
            "worker node-ID changes must invalidate old syntax and semantic cache entries"
        );
    }

    #[test]
    fn go_source_key_tracks_regeneration_but_not_explicit_exclusions() -> anyhow::Result<()> {
        use crate::repository_inventory::with_inventory_filter;

        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::write(root.join("go.mod"), "module example.test/app\n")?;
        fs::write(root.join(".gitignore"), "*.pb.go\n")?;
        let generated = root.join("api.pb.go");
        let excluded = root.join("hide.pb.go");
        let config = Config::parse("[scan]\nexclude = ['hide.*']")?;
        // 毎回別のスキャンとして評価する。Go コマンドもワーカーも起動しない。
        let key = || {
            with_inventory_filter(&config, || {
                let memoized =
                    go_source_fingerprint(root, ToolOutputCheck::Memoized).expect("Go input");
                let fresh =
                    go_source_fingerprint(root, ToolOutputCheck::Rerun).expect("Go recheck");
                assert_eq!(memoized, fresh);
                Ok(fresh)
            })
        };
        let empty = key()?;
        fs::write(&generated, "package app\nfunc A() {}\n")?;
        let before = key()?;
        assert_ne!(before, empty);
        fs::write(&excluded, "package app\nfunc Duplicate() {}\n")?;
        fs::write(root.join("hide.txt"), "excluded asset")?;
        assert_eq!(key()?, before);
        fs::write(&generated, "package app\nfunc B() {}\n")?;
        let changed = key()?;
        assert_ne!(changed, before);
        fs::rename(&generated, root.join("renamed.pb.go"))?;
        assert_ne!(key()?, changed);
        fs::remove_file(root.join("renamed.pb.go"))?;
        assert_eq!(key()?, empty);
        Ok(())
    }

    // Go コマンドもワーカーも起動せず、事前確認と再確認のキーが一致することも固定する。
    fn go_input_key(root: &Path, config: &Config) -> String {
        crate::repository_inventory::with_inventory_filter(config, || {
            let memoized =
                go_source_fingerprint(root, ToolOutputCheck::Memoized).expect("Go input");
            let fresh = go_source_fingerprint(root, ToolOutputCheck::Rerun).expect("Go recheck");
            assert_eq!(memoized, fresh);
            Ok(fresh)
        })
        .expect("inventory filter")
    }

    #[test]
    fn go_source_key_tracks_ignored_embed_data() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir_all(root.join("app/data"))?;
        fs::write(root.join("go.mod"), "module example.test/app\n")?;
        fs::write(
            root.join(".gitignore"),
            "generated*\nhide.txt\nunrelated.bin\n*.pb.go\ntarget/\n",
        )?;
        fs::write(
            root.join("app/main.go"),
            "package app\nimport _ \"embed\"\n//go:embed data/*.txt\nvar data string\n",
        )?;
        fs::write(root.join("app/data/keep.txt"), "keep")?;
        let config = Config::parse("[scan]\nexclude = ['app/data/hide.txt']")?;
        let key = || go_input_key(root, &config);

        let empty = key();
        let generated = root.join("app/data/generated.txt");
        fs::write(&generated, "one")?;
        let added = key();
        assert_ne!(added, empty);
        // 長さが同じ書き換えも内容で検出する。
        fs::write(&generated, "two")?;
        let edited = key();
        assert_ne!(edited, added);
        // 明示除外、パターンに一致しないファイル、別のディレクトリは入力にしない。
        fs::write(root.join("app/data/hide.txt"), "excluded")?;
        fs::write(root.join("app/data/unrelated.bin"), "unmatched")?;
        fs::write(root.join("generated.txt"), "outside the pattern")?;
        assert_eq!(key(), edited);
        fs::remove_file(&generated)?;
        assert_eq!(key(), empty);

        // 一覧外の生成コードが持つ指示と、一覧から外れるディレクトリも対象にする。
        fs::write(
            root.join("app/assets.pb.go"),
            "package app\n//go:embed all:target\nvar assets embed.FS\n",
        )?;
        let directive = key();
        fs::create_dir_all(root.join("app/target"))?;
        fs::write(root.join("app/target/.generated"), "built")?;
        assert_ne!(key(), directive);
        Ok(())
    }

    #[test]
    fn go_source_key_reuses_directives_only_while_the_source_is_unchanged() -> anyhow::Result<()> {
        use crate::repository_inventory::with_inventory_filter;

        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let source = root.join("main.go");
        fs::create_dir(root.join("data"))?;
        fs::write(root.join("data/a.txt"), "a")?;
        fs::write(&source, "package app\n//go:embed data/a.txt\n")?;
        let resolve = || -> anyhow::Result<usize> {
            let mut directives = EmbedDirectives::default();
            directives.read_source(&root, "main.go")?;
            Ok(directives.resolve(&root)?.inputs.len())
        };
        with_inventory_filter(&Config::default(), || {
            // 事前のハッシュ計算が渡した内容を使い、ソースを読み直さない。
            thread::sleep(RACY_STAMP_WINDOW + Duration::from_millis(50));
            let stamp = file_stamp_from_metadata(&fs::metadata(&source)?, RACY_STAMP_WINDOW);
            go_embed::remember_source("main.go", stamp, b"package app\n");
            assert_eq!(resolve()?, usize::from(stamp.is_none()));
            fs::write(&source, "package app\n//go:embed data/a.txt data\n")?;
            assert_eq!(resolve()?, 2);
            Ok(())
        })
    }

    #[test]
    fn go_source_key_is_unavailable_while_the_active_store_is_embedded() -> anyhow::Result<()> {
        use crate::repository_inventory::{InventoryFilter, SCAN_FILTER};

        let root = tempfile::tempdir()?;
        let root = root.path();
        fs::create_dir(root.join("data"))?;
        fs::write(root.join(".gitignore"), "data/\n")?;
        fs::write(root.join("data/graph.sqlite"), "store")?;
        let key = |name: &str, exclude: bool| {
            let source = format!("package app\n//go:embed \"data/{name}\"\n");
            fs::write(root.join("main.go"), source).expect("fixture source");
            let mut config = Config::default();
            if exclude {
                config.scan.exclude.push("data".into());
            }
            let mut filter = InventoryFilter::new(&config).expect("inventory filter");
            filter.store_path = Some(root.join("data/graph.sqlite"));
            SCAN_FILTER.sync_scope(filter, || {
                let memoized = go_source_fingerprint(root, ToolOutputCheck::Memoized);
                assert_eq!(
                    memoized,
                    go_source_fingerprint(root, ToolOutputCheck::Rerun)
                );
                memoized
            })
        };
        // ワーカーは Store の大きさもグラフに含める。変化を追えないので再利用しない。
        for suffix in [
            "",
            "-wal",
            "-shm",
            "-journal",
            ".writer-lock",
            ".daemon-lock",
            ".daemon-stop",
            ".daemon-stop.lock",
            ".daemon-stop.tmp-4242-6f1c1e0a-3b52-4c0e-9f0d-2a7b8c9d0e1f",
            ".daemon-status.json",
            ".daemon-status.json.tmp-4242-6f1c1e0a-3b52-4c0e-9f0d-2a7b8c9d0e1f",
            ".operations.sqlite",
            ".operations.sqlite-wal",
            ".operations.sqlite-shm",
            ".operations.sqlite-journal",
            ".operations.sqlite.runner-purge-lock",
        ] {
            let name = format!("graph.sqlite{suffix}");
            fs::write(root.join("data").join(&name), "state")?;
            assert_eq!(key(&name, false), Err(()), "{name}");
            // 明示除外した Store はワーカーも埋め込まない。
            assert!(key(&name, true).is_ok(), "{name}");
        }
        // 名前の先頭が Store と同じだけのデータは、通常の入力として追跡する。
        for name in [
            "graph.sqlite.txt",
            "graph.sqlite-notes",
            "graph.sqlite-wal.txt",
            "graph.sqlite.daemon-stop.tmp-notes",
            // 版番号は 4 でも variant が RFC 4122 ではない値と、実在しないプロセス。
            "graph.sqlite.daemon-stop.tmp-4242-6f1c1e0a-3b52-4c0e-1f0d-2a7b8c9d0e1f",
            "graph.sqlite.daemon-stop.tmp-4242-6f1c1e0a-3b52-4c0e-cf0d-2a7b8c9d0e1f",
            "graph.sqlite.daemon-stop.tmp-0-6f1c1e0a-3b52-4c0e-9f0d-2a7b8c9d0e1f",
            "graph.sqlite.daemon-stop.tmp-4242-6f1c1e0a-3b52-1c0e-9f0d-2a7b8c9d0e1f",
            "graph.sqlite.daemon-status.json.tmp-1",
            "graph.sqlite.daemon-status.json.tmp-4242-6f1c1e0a-3b52-4c0e-9f0d-2a7b8c9d0e1f.txt",
            "graph.sqlite.daemon-status.json.tmp-4242-6f1c1e0a3b524c0e9f0d2a7b8c9d0e1f",
            "graph.sqlite.daemon-status.json.tmp-+4242-6f1c1e0a-3b52-4c0e-9f0d-2a7b8c9d0e1f",
        ] {
            let path = root.join("data").join(name);
            let missing = key(name, false).expect("Go input");
            fs::write(&path, "one")?;
            let added = key(name, false).expect("Go input");
            assert_ne!(added, missing, "{name}");
            fs::write(&path, "two")?;
            assert_ne!(key(name, false).expect("Go input"), added, "{name}");
            fs::remove_file(path)?;
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn go_source_key_never_follows_links_into_version_control() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir_all(root.join("app"))?;
        fs::create_dir_all(root.join(".hg/store"))?;
        fs::write(root.join(".hg/store/state.txt"), "one")?;
        symlink(root.join(".hg"), root.join("app/metadata"))?;
        symlink(root.join(".hg/store"), root.join("app/nested"))?;
        fs::write(
            root.join("app/main.go"),
            "package app\n//go:embed metadata/store/*.txt metadata/store nested/state.txt nested/*\n",
        )?;
        let config = Config::default();
        let before = go_input_key(root, &config);
        fs::write(root.join(".hg/store/state.txt"), "changed")?;
        fs::write(root.join(".hg/store/added.txt"), "added")?;
        assert_eq!(go_input_key(root, &config), before);
        Ok(())
    }

    #[test]
    #[cfg(all(unix, not(target_vendor = "apple")))]
    fn go_source_key_is_unavailable_for_embed_names_outside_utf8() -> anyhow::Result<()> {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir(root.join("data"))?;
        fs::write(root.join(".gitignore"), "data/\n")?;
        fs::write(
            root.join("main.go"),
            "package app\n//go:embed data/??.txt\n",
        )?;
        assert!(go_source_fingerprint(root, ToolOutputCheck::Rerun).is_ok());
        let name = std::ffi::OsStr::from_bytes(b"\xe3\x81.txt");
        fs::write(root.join("data").join(name), "one")?;
        assert_eq!(go_source_fingerprint(root, ToolOutputCheck::Rerun), Err(()));
        Ok(())
    }

    #[test]
    fn go_source_key_ignores_directives_inside_literals_and_block_comments() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir(root.join("data"))?;
        fs::write(root.join(".gitignore"), "data/\n")?;
        fs::write(
            root.join("main.go"),
            "package app\nvar text = `\n//go:embed data/raw.txt\n`\n/*\n//go:embed data/block.txt\n*/\n//go:embed data/real.txt\nvar data string\n",
        )?;
        for name in ["raw.txt", "block.txt", "real.txt"] {
            fs::write(root.join("data").join(name), "one")?;
        }
        let config = Config::default();
        let before = go_input_key(root, &config);
        fs::write(root.join("data/raw.txt"), "changed")?;
        fs::write(root.join("data/block.txt"), "changed")?;
        assert_eq!(go_input_key(root, &config), before);
        fs::write(root.join("data/real.txt"), "changed")?;
        assert_ne!(go_input_key(root, &config), before);
        Ok(())
    }

    #[test]
    fn go_source_key_fails_closed_for_unrepresentable_or_unbounded_directives() -> anyhow::Result<()>
    {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let key = |source: &[u8]| {
            fs::write(root.join("main.go"), source).expect("fixture source");
            go_source_fingerprint(root, ToolOutputCheck::Rerun)
        };
        assert!(key(b"package app\n//go:embed data.txt\n").is_ok());
        // Go はソースのバイト列をそのまま名前に使う。置換文字では同じ名前を探せない。
        assert_eq!(key(b"package app\n//go:embed data/\xff.txt\n"), Err(()));
        assert_eq!(
            key(b"package app\n//go:embed \"data/\\xff.txt\"\n"),
            Err(())
        );
        let patterns = " a".repeat(100_001);
        let source = format!("package app\n//go:embed{patterns}\n");
        assert_eq!(key(source.as_bytes()), Err(()));
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn go_source_key_accepts_unreadable_and_linked_embed_data() -> anyhow::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir()?;
        let root = temp.path().join("project");
        let outside = temp.path().join("outside.txt");
        fs::create_dir_all(root.join("data"))?;
        fs::write(&outside, "one")?;
        fs::write(root.join("go.mod"), "module example.test/app\n")?;
        fs::write(root.join(".gitignore"), "data/\n")?;
        fs::write(root.join("main.go"), "package app\n//go:embed data/*\n")?;
        let config = Config::default();
        let empty = go_input_key(&root, &config);
        // 空のディレクトリは一致するファイルがなくても go list の診断を変える。
        fs::create_dir(root.join("data/empty"))?;
        let directory = go_input_key(&root, &config);
        assert_ne!(directory, empty);
        symlink(&outside, root.join("data/link.txt"))?;
        let linked = go_input_key(&root, &config);
        assert_ne!(linked, directory);
        fs::write(&outside, "two")?;
        assert_eq!(go_input_key(&root, &config), linked);
        let private = root.join("data/private.txt");
        fs::write(&private, "secret")?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000))?;
        assert_ne!(go_input_key(&root, &config), linked);
        Ok(())
    }

    #[test]
    fn web_execution_identity_tracks_origin_even_when_tools_are_memoized() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let memo = ToolFingerprintMemo::default();
        let worker = WorkerSpec {
            adapter: AdapterKind::Web,
            program: "node".into(),
            leading_args: vec![],
            display: "Web fixture".into(),
            artifact_path: root.path().join("worker.mjs"),
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        };
        let workers = [(AdapterKind::Web, worker)];
        let identity = || {
            fingerprint_toolchains_with(&memo, root.path(), &workers, ToolOutputCheck::Memoized)
                .expect("Web execution identity")
        };
        let unbound = identity();
        fs::create_dir(root.path().join(".git"))?;
        let config = root.path().join(".git/config");
        fs::write(
            &config,
            "[remote \"origin\"]\nurl=https://example.test/one\n",
        )?;
        let first = identity();
        assert_ne!(first, unbound);
        fs::write(
            &config,
            "[remote \"origin\"]\nurl=https://example.test/two\n",
        )?;
        assert_ne!(first, identity());
        fs::remove_file(config)?;
        assert_eq!(identity(), unbound);

        // pnpm picks the lockfile by the branch only with this setting.
        let head = root.path().join(".git/HEAD");
        fs::write(&head, "ref: refs/heads/one\n")?;
        assert_eq!(identity(), unbound);
        fs::write(
            root.path().join("pnpm-workspace.yaml"),
            "gitBranchLockfile: true\n",
        )?;
        let branch = identity();
        assert_ne!(branch, unbound);
        fs::write(&head, "ref: refs/heads/two\n")?;
        assert_ne!(branch, identity());
        Ok(())
    }

    #[test]
    fn compiler_precise_cache_key_is_input_only_and_separate_from_build_cache() {
        let input = compiler_cache_input();
        let original = compiler_precise_cache_key(&input);
        assert_eq!(original.layer, CacheLayer::CompilerPrecise);
        assert!(!original.dimensions.contains_key("run_id"));
        assert!(!original.dimensions.contains_key("validated_output"));

        let mutations: [fn(&mut CompilerPreciseCacheInput); 22] = [
            |value| value.base_snapshot_id.push_str("-changed"),
            |value| value.root_in_scan.push_str("-changed"),
            |value| value.profile_selection_plan_id.push_str("-changed"),
            |value| value.repository_content_digest.push_str("-changed"),
            |value| value.source_root_digest.push_str("-changed"),
            |value| value.manifest_lock_config_digest.push_str("-changed"),
            |value| value.staging_metadata_digest.push_str("-changed"),
            |value| value.cargo_dependency_cache_digest.push_str("-changed"),
            |value| value.compiler_pack_attestation.manifest_sha256.push('a'),
            |value| value.compiler_pack_attestation.closed_tree_sha256.push('a'),
            |value| value.compiler_pack_attestation.host.push_str("-changed"),
            |value| value.compiler_pack_attestation.cargo_sha256.push('a'),
            |value| value.compiler_pack_attestation.rustc_sha256.push('a'),
            |value| value.compiler_pack_attestation.wrapper_sha256.push('a'),
            |value| value.compiler_pack_attestation.query_sha256.push('a'),
            |value| value.rustc_commit.push_str("-changed"),
            |value| value.command_plan_input_digest.push_str("-changed"),
            |value| value.host_tool_identity_digest.push_str("-changed"),
            |value| value.approved_environment_digest.push_str("-changed"),
            |value| value.engine_digest.push_str("-changed"),
            |value| value.target.push_str("-changed"),
            |value| value.contract_identity_digest.push_str("-changed"),
        ];
        for mutate in mutations {
            let mut changed = input.clone();
            mutate(&mut changed);
            assert_ne!(compiler_precise_cache_key(&changed).key, original.key);
        }
    }

    #[test]
    fn semantic_cache_fingerprints_the_effective_verified_rust_pair() {
        let root = tempfile::tempdir().unwrap();
        let (selection, rustc, cargo) = verified_rust_toolchain_identities(
            &ToolFingerprintMemo::disabled(),
            root.path(),
            ToolOutputCheck::Rerun,
        )
        .expect("verified Rust baseline");
        assert!(matches!(
            selection.as_str(),
            "installed-verified-baseline" | "host-default"
        ));
        assert!(rustc.starts_with("sha256:"));
        assert!(cargo.starts_with("sha256:"));
        assert_ne!(rustc, cargo);
    }

    #[cfg(unix)]
    #[test]
    fn cache_tool_probe_enforces_timeout_and_output_limits() {
        let mut stalled = Command::new("sh");
        stalled.args(["-c", "sleep 30 & wait"]);
        let started = Instant::now();
        assert!(bounded_cache_tool_output(stalled, Duration::from_millis(100), 1024).is_err());
        assert!(started.elapsed() < Duration::from_secs(3));

        let mut noisy = Command::new("sh");
        noisy.args(["-c", "while :; do printf '0123456789'; done"]);
        let started = Instant::now();
        assert!(bounded_cache_tool_output(noisy, Duration::from_secs(3), 1024).is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    fn write_probe(path: &Path, version: &str) {
        use std::os::unix::fs::PermissionsExt;

        fs::write(path, format!("#!/bin/sh\necho {version}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// One scan hashes a tool artifact and runs its probe once; later
    /// memoized lookups re-stat it only, a re-run probe reuses the digest, a
    /// replaced artifact is read again, and another scan starts over.
    #[cfg(unix)]
    #[test]
    fn tool_fingerprint_memo_reuses_unchanged_artifacts_within_one_scan() {
        let root = tempfile::tempdir().unwrap();
        let tools = tempfile::tempdir().unwrap();
        let probe = tools.path().join("probe");
        write_probe(&probe, "probe-v1");
        let identity = |memo: &ToolFingerprintMemo, check| {
            tool_identity_at(memo, root.path(), "probe", &probe, &["--version"], check).unwrap()
        };

        let memo = ToolFingerprintMemo::without_racy_window();
        let (first, stdout) = identity(&memo, ToolOutputCheck::Memoized);
        assert_eq!(stdout, b"probe-v1\n");
        assert_eq!((memo.full_reads(), memo.tool_runs()), (1, 1));
        assert_eq!(identity(&memo, ToolOutputCheck::Memoized).0, first);
        assert_eq!(
            (memo.full_reads(), memo.tool_runs()),
            (1, 1),
            "a memoized lookup of an unchanged tool must neither hash nor run it"
        );
        assert_eq!(identity(&memo, ToolOutputCheck::Rerun).0, first);
        assert_eq!(
            (memo.full_reads(), memo.tool_runs()),
            (1, 2),
            "a re-run probe reuses the digest of an unchanged artifact"
        );

        // Same-length replacement through a rename: a new inode.
        let staged = tools.path().join("probe.next");
        write_probe(&staged, "probe-v2");
        fs::rename(&staged, &probe).unwrap();
        let (replaced, stdout) = identity(&memo, ToolOutputCheck::Memoized);
        assert_eq!(stdout, b"probe-v2\n");
        assert_ne!(replaced, first);
        assert_eq!((memo.full_reads(), memo.tool_runs()), (2, 3));

        // In-place rewrite. The length differs so the test does not depend
        // on the file system's timestamp granularity.
        write_probe(&probe, "probe-v3-rewritten");
        assert_ne!(identity(&memo, ToolOutputCheck::Rerun).0, replaced);
        assert_eq!((memo.full_reads(), memo.tool_runs()), (3, 4));

        let next_scan = ToolFingerprintMemo::without_racy_window();
        identity(&next_scan, ToolOutputCheck::Memoized);
        assert_eq!(
            (next_scan.full_reads(), next_scan.tool_runs()),
            (1, 1),
            "a new scan must not inherit another scan's observations"
        );

        let disabled = ToolFingerprintMemo::disabled();
        identity(&disabled, ToolOutputCheck::Memoized);
        identity(&disabled, ToolOutputCheck::Memoized);
        assert_eq!(
            (disabled.full_reads(), disabled.tool_runs()),
            (4, 2),
            "without a memo every probe reads the artifact before and after it runs"
        );

        // A file changed within the racy window is never trusted by stamp.
        let recent = ToolFingerprintMemo::default();
        identity(&recent, ToolOutputCheck::Memoized);
        identity(&recent, ToolOutputCheck::Memoized);
        assert_eq!((recent.full_reads(), recent.tool_runs()), (4, 2));
    }

    #[cfg(unix)]
    #[test]
    fn repository_internal_symlink_is_fingerprinted_and_revalidated() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("CLAUDE.md"), "first\n").unwrap();
        symlink("CLAUDE.md", root.path().join("WARP.md")).unwrap();
        let profile_plan_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let ScanCachePreparation::Ready(first) =
            prepare_scan_cache(root.path(), &Config::default(), &[], None, &profile_plan_id)
        else {
            panic!("root-confined symlink must remain cacheable");
        };
        assert_eq!(first.symlink_proofs.len(), 1);
        validate_scan_cache_hit_inputs(root.path(), &first).unwrap();

        fs::remove_file(root.path().join("WARP.md")).unwrap();
        symlink("./CLAUDE.md", root.path().join("WARP.md")).unwrap();
        let relinked_rejection = validate_scan_cache_hit_inputs(root.path(), &first).unwrap_err();
        assert_eq!(
            relinked_rejection,
            CacheRejection::at_path(
                "symlink-input-changed-before-cache-hit-promotion",
                "WARP.md"
            )
        );
        let ScanCachePreparation::Ready(relinked) =
            prepare_scan_cache(root.path(), &Config::default(), &[], None, &profile_plan_id)
        else {
            panic!("relinked root-confined symlink must remain cacheable");
        };
        assert_ne!(first.syntax.key, relinked.syntax.key);

        fs::write(root.path().join("CLAUDE.md"), "other\n").unwrap();
        let rejection = validate_scan_cache_hit_inputs(root.path(), &relinked).unwrap_err();
        assert_eq!(
            rejection,
            CacheRejection::at_path(
                "symlink-input-changed-before-cache-hit-promotion",
                "WARP.md"
            )
        );
        let ScanCachePreparation::Ready(changed) =
            prepare_scan_cache(root.path(), &Config::default(), &[], None, &profile_plan_id)
        else {
            panic!("changed root-confined symlink must remain cacheable");
        };
        assert_ne!(relinked.syntax.key, changed.syntax.key);
        assert_ne!(
            relinked.semantic.unwrap().key,
            changed.semantic.unwrap().key
        );
    }

    #[cfg(unix)]
    #[test]
    fn absolute_internal_symlink_identity_is_checkout_independent() {
        use std::os::unix::fs::symlink;

        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for root in [&first, &second] {
            fs::write(root.path().join("CLAUDE.md"), "fixture\n").unwrap();
            symlink(root.path().join("CLAUDE.md"), root.path().join("WARP.md")).unwrap();
        }
        let profile_plan_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let ScanCachePreparation::Ready(first_plan) = prepare_scan_cache(
            first.path(),
            &Config::default(),
            &[],
            None,
            &profile_plan_id,
        ) else {
            panic!("first absolute internal symlink must remain cacheable");
        };
        let ScanCachePreparation::Ready(second_plan) = prepare_scan_cache(
            second.path(),
            &Config::default(),
            &[],
            None,
            &profile_plan_id,
        ) else {
            panic!("second absolute internal symlink must remain cacheable");
        };
        assert_eq!(first_plan.syntax.key, second_plan.syntax.key);
        assert_eq!(
            first_plan.semantic.unwrap().key,
            second_plan.semantic.unwrap().key
        );
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_symlink_shapes_fail_closed_with_repository_relative_paths() {
        use std::os::unix::fs::symlink;

        let profile_plan_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let outside_root = tempfile::tempdir().unwrap();
        let outside_target = outside_root.path().join("outside.md");
        fs::write(&outside_target, "outside\n").unwrap();

        let root_out = tempfile::tempdir().unwrap();
        symlink(&outside_target, root_out.path().join("WARP.md")).unwrap();
        let ScanCachePreparation::Rejected(root_out_rejection) = prepare_scan_cache(
            root_out.path(),
            &Config::default(),
            &[],
            None,
            &profile_plan_id,
        ) else {
            panic!("root-out symlink must reject caching");
        };
        assert_eq!(
            root_out_rejection,
            CacheRejection::at_path("symlink-target-outside-root", "WARP.md")
        );

        let dangling = tempfile::tempdir().unwrap();
        symlink("missing.md", dangling.path().join("WARP.md")).unwrap();
        let ScanCachePreparation::Rejected(dangling_rejection) = prepare_scan_cache(
            dangling.path(),
            &Config::default(),
            &[],
            None,
            &profile_plan_id,
        ) else {
            panic!("dangling symlink must reject caching");
        };
        assert_eq!(
            dangling_rejection,
            CacheRejection::at_path("dangling-symlink", "WARP.md")
        );

        let looped = tempfile::tempdir().unwrap();
        symlink("second.md", looped.path().join("first.md")).unwrap();
        symlink("first.md", looped.path().join("second.md")).unwrap();
        let ScanCachePreparation::Rejected(loop_rejection) = prepare_scan_cache(
            looped.path(),
            &Config::default(),
            &[],
            None,
            &profile_plan_id,
        ) else {
            panic!("symlink loop must reject caching");
        };
        assert_eq!(
            loop_rejection,
            CacheRejection::at_path("symlink-loop", "first.md")
        );
    }

    #[test]
    fn inventory_identity_is_checkout_independent_and_content_sensitive() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for root in [first.path(), second.path()] {
            fs::create_dir(root.join("src")).unwrap();
            fs::write(root.join("src/lib.rs"), "pub fn answer() -> u8 { 42 }\n").unwrap();
            fs::write(root.join("Cargo.toml"), "[package]\nname='fixture'\n").unwrap();
        }
        let first_fingerprint = fingerprint_inventory(first.path(), None).unwrap();
        let second_fingerprint = fingerprint_inventory(second.path(), None).unwrap();
        assert_eq!(first_fingerprint.all, second_fingerprint.all);
        assert_eq!(first_fingerprint.manifests, second_fingerprint.manifests);

        fs::write(
            second.path().join("src/lib.rs"),
            "pub fn answer() -> u8 { 43 }\n",
        )
        .unwrap();
        let changed = fingerprint_inventory(second.path(), None).unwrap();
        assert_ne!(first_fingerprint.all, changed.all);
        assert_eq!(first_fingerprint.manifests, changed.manifests);
    }

    #[test]
    fn inventory_identity_ignores_internal_compiler_pack_state() {
        let checkout = tempfile::tempdir().unwrap();
        fs::create_dir(checkout.path().join("src")).unwrap();
        fs::write(checkout.path().join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
        let before = fingerprint_inventory(checkout.path(), None).unwrap();

        let pack = checkout.path().join(".depgraph/compiler-pack");
        fs::create_dir_all(&pack).unwrap();
        fs::write(
            pack.join("manifest.json"),
            r#"{"schema_version":"hostile-safe-scan-canary"}"#,
        )
        .unwrap();
        fs::write(pack.join("cargo"), b"armed project-local executable").unwrap();
        let after = fingerprint_inventory(checkout.path(), None).unwrap();

        assert_eq!(before.all, after.all);
        assert_eq!(before.manifests, after.manifests);
        assert_eq!(before.generated, after.generated);
    }

    #[test]
    fn inventory_identity_ignores_gitignored_worktrees_and_next_outputs() {
        let checkout = tempfile::tempdir().unwrap();
        fs::create_dir_all(checkout.path().join("src")).unwrap();
        fs::create_dir_all(checkout.path().join(".branches/feature/.next/dev/build")).unwrap();
        fs::write(checkout.path().join(".gitignore"), ".branches/\n.next/\n").unwrap();
        fs::write(
            checkout.path().join("src/app.ts"),
            "export const value = 1;\n",
        )
        .unwrap();
        fs::write(
            checkout
                .path()
                .join(".branches/feature/.next/dev/build/postcss.js"),
            "generated one\n",
        )
        .unwrap();
        let before = fingerprint_inventory(checkout.path(), None).unwrap();

        fs::write(
            checkout
                .path()
                .join(".branches/feature/.next/dev/build/postcss.js"),
            "generated two\n",
        )
        .unwrap();
        let after = fingerprint_inventory(checkout.path(), None).unwrap();
        assert_eq!(before.all, after.all);
        assert_eq!(before.manifests, after.manifests);
        assert_eq!(before.generated, after.generated);
    }

    #[test]
    fn inventory_tracks_output_named_directories_and_scan_roots() {
        let checkout = tempfile::tempdir().unwrap();
        fs::create_dir(checkout.path().join("build")).unwrap();
        let source = checkout.path().join("build/main.go");
        fs::write(&source, "package build\n\nconst value = 1\n").unwrap();
        let before = fingerprint_inventory(checkout.path(), None).unwrap();
        fs::write(&source, "package build\n\nconst value = 2\n").unwrap();
        let after = fingerprint_inventory(checkout.path(), None).unwrap();
        assert_ne!(before.all, after.all);

        let parent = tempfile::tempdir().unwrap();
        let named_root = parent.path().join("target");
        fs::create_dir(&named_root).unwrap();
        let root_source = named_root.join("lib.rs");
        fs::write(&root_source, "pub const VALUE: u8 = 1;\n").unwrap();
        let before = fingerprint_inventory(&named_root, None).unwrap();
        fs::write(&root_source, "pub const VALUE: u8 = 2;\n").unwrap();
        let after = fingerprint_inventory(&named_root, None).unwrap();
        assert_ne!(before.all, after.all);
    }

    #[test]
    fn scan_selection_changes_keys_even_if_paths_are_unchanged() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("package.json"), "{}").unwrap();
        let keys = |profiles: &[&str], exclude: &[&str]| {
            let options = crate::scan::ScanOptions {
                profiles: profiles.iter().map(|name| name.to_string()).collect(),
                exclude: exclude.iter().map(|glob| glob.to_string()).collect(),
            };
            options
                .with_plan(Config::default(), |config| {
                    let ScanCachePreparation::Ready(plan) =
                        prepare_scan_cache(root.path(), config, &[], None, "same-plan")
                    else {
                        panic!("expected cache plan")
                    };
                    Ok((plan.syntax.key, plan.semantic.unwrap().key))
                })
                .unwrap()
        };
        let browser = keys(&["browser"], &[]);
        let server = keys(&["server"], &[]);
        assert_eq!(browser.0, server.0);
        assert_ne!(browser.1, server.1);
        assert_ne!(browser.0, keys(&["browser"], &["absent/**"]).0);
        assert_ne!(keys(&["web"], &[]).1, keys(&[], &[]).1);
        assert_eq!(
            keys(&["browser", "server"], &["a", "b"]),
            keys(&["server", "browser", "server"], &["b", "a"])
        );
    }

    #[test]
    fn syntax_key_excludes_profile_while_semantic_key_includes_it() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("README.md"), "fixture").unwrap();
        fs::write(root.path().join(".depgraph.toml"), "schema_version = 1\n").unwrap();
        let mut first = Config::default();
        let mut second = Config::default();
        let ScanCachePreparation::Ready(first_plan) = prepare_scan_cache(
            root.path(),
            &first,
            &[],
            None,
            &format!("profile-selection-plan:sha256:{}", "1".repeat(64)),
        ) else {
            panic!("first cache plan must be available");
        };
        second.profiles.rust_features.push("serde".to_owned());
        fs::write(
            root.path().join(".depgraph.toml"),
            "schema_version = 1\n[profiles]\nrust_features = ['serde']\n",
        )
        .unwrap();
        let ScanCachePreparation::Ready(second_plan) = prepare_scan_cache(
            root.path(),
            &second,
            &[],
            None,
            &format!("profile-selection-plan:sha256:{}", "2".repeat(64)),
        ) else {
            panic!("second cache plan must be available");
        };
        assert_eq!(first_plan.syntax.key, second_plan.syntax.key);
        assert_ne!(
            first_plan.semantic.as_ref().unwrap().key,
            second_plan.semantic.as_ref().unwrap().key
        );

        first.scan.max_stderr_bytes += 1;
        let ScanCachePreparation::Ready(scan_changed) = prepare_scan_cache(
            root.path(),
            &first,
            &[],
            None,
            &format!("profile-selection-plan:sha256:{}", "1".repeat(64)),
        ) else {
            panic!("changed scan cache plan must be available");
        };
        assert_ne!(first_plan.syntax.key, scan_changed.syntax.key);
    }

    #[test]
    fn go_dependency_witness_fails_closed_to_a_rescan() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("go.mod"),
            "module example.test/app\n\nrequire example.test/dep v1.0.0\n",
        )
        .unwrap();
        let ScanCachePreparation::Ready(plan) = prepare_scan_cache(
            root.path(),
            &Config::default(),
            &[],
            None,
            &format!("profile-selection-plan:sha256:{}", "1".repeat(64)),
        ) else {
            panic!("syntax cache must remain available");
        };
        assert!(plan.semantic.is_none());
        assert_eq!(
            plan.semantic_reject_reason,
            Some("dependency-witness-unavailable")
        );
        assert_eq!(plan.go_dependency_witness.status(), "unavailable");
    }

    #[test]
    fn profile_plan_identity_invalidates_only_the_semantic_cache_layer() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("lib.rs"), "pub fn fixture() {}\n").unwrap();
        let first_id = format!("profile-selection-plan:sha256:{}", "1".repeat(64));
        let second_id = format!("profile-selection-plan:sha256:{}", "2".repeat(64));
        let ScanCachePreparation::Ready(first) =
            prepare_scan_cache(root.path(), &Config::default(), &[], None, &first_id)
        else {
            panic!("first cache plan must be available");
        };
        let ScanCachePreparation::Ready(second) =
            prepare_scan_cache(root.path(), &Config::default(), &[], None, &second_id)
        else {
            panic!("second cache plan must be available");
        };
        assert_eq!(first.syntax, second.syntax);
        assert_ne!(first.semantic, second.semantic);
        assert_eq!(
            first
                .semantic
                .as_ref()
                .unwrap()
                .dimensions
                .get("profile_plan"),
            Some(&first_id)
        );
    }
    #[test]
    fn installed_declarations_invalidate_cache_and_scan_input_proofs() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("index.ts"), "import 'library';").unwrap();
        let package = root.path().join("node_modules/library");
        fs::create_dir_all(&package).unwrap();
        fs::write(package.join("index.d.ts"), "export type T = string;").unwrap();
        let before = fingerprint_inventory(root.path(), None).unwrap();
        assert_eq!(
            before.all,
            fingerprint_scan_inputs(root.path(), None).unwrap()
        );
        fs::write(package.join("index.d.ts"), "export type T = number;").unwrap();
        let after = fingerprint_inventory(root.path(), None).unwrap();
        assert_ne!(before.all, after.all);
        assert_ne!(before.manifests, after.manifests);
        assert_eq!(
            after.all,
            fingerprint_scan_inputs(root.path(), None).unwrap()
        );
    }

    #[test]
    fn verify_inputs_against_preflight_witness_detects_mutations_and_matches_parallel_scan_inputs()
    {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        fs::create_dir_all(&src).unwrap();
        // Exceed PARALLEL_HASH_MIN_FILES (64) so parallel chunking runs in
        // `fingerprint_inventory_inner`, `fingerprint_scan_inputs`, and
        // `verify_inputs_against_preflight_witness`.
        let file_count = PARALLEL_HASH_MIN_FILES + 16;
        for index in 0..file_count {
            fs::write(
                src.join(format!("mod_{index:02}.ts")),
                format!("export const v{index:02} = {index:02};\n"),
            )
            .unwrap();
        }
        fs::write(root.path().join(".depgraph.toml"), "schema_version = 1\n").unwrap();
        let decl_dir = root.path().join("node_modules/pkg");
        fs::create_dir_all(&decl_dir).unwrap();
        fs::write(decl_dir.join("index.d.ts"), "export type X = string;\n").unwrap();

        let memo = ToolFingerprintMemo::default();
        let profile_plan = format!("profile-selection-plan:sha256:{}", "a".repeat(64));
        let (preparation, witness) = prepare_scan_cache_with(
            &memo,
            ToolOutputCheck::Memoized,
            root.path(),
            &Config::default(),
            &[],
            None,
            &profile_plan,
            None,
            true,
        );
        let ScanCachePreparation::Ready(plan) = preparation else {
            panic!("cache plan must be ready");
        };
        let witness = witness.expect("capture_witness=true must return preflight witness");
        assert!(witness.non_store_paths.len() >= PARALLEL_HASH_MIN_FILES);
        let scan_inputs = fingerprint_scan_inputs(root.path(), None).unwrap();
        assert_eq!(witness.all_digest, scan_inputs);
        assert_eq!(
            plan.syntax
                .dimensions
                .get("file_content")
                .map(String::as_str),
            Some(scan_inputs.as_str())
        );
        assert!(verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));

        // Regular `.depgraph.toml` content edits are excluded from `file_content`
        // (syntax key), matching `fingerprint_scan_inputs`.
        fs::write(
            root.path().join(".depgraph.toml"),
            "schema_version = 1\n# edited\n",
        )
        .unwrap();
        assert!(verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));

        // Same-length content mutation of a source file must be rejected.
        fs::write(src.join("mod_17.ts"), "export const v17 = 99;\n").unwrap();
        assert!(!verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));
        fs::write(src.join("mod_17.ts"), "export const v17 = 17;\n").unwrap();
        assert!(verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));

        // Installed `.d.ts` edit must be rejected.
        fs::write(decl_dir.join("index.d.ts"), "export type X = number;\n").unwrap();
        assert!(!verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));
        fs::write(decl_dir.join("index.d.ts"), "export type X = string;\n").unwrap();
        assert!(verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));

        // File addition must be rejected.
        fs::write(src.join("added.ts"), "export const extra = 1;\n").unwrap();
        assert!(!verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));
        fs::remove_file(src.join("added.ts")).unwrap();
        assert!(verify_inputs_against_preflight_witness(
            root.path(),
            None,
            &witness
        ));

        // Replacing `.depgraph.toml` with a symlink fails closed.
        #[cfg(unix)]
        {
            let target = root.path().join("src/mod_00.ts");
            fs::remove_file(root.path().join(".depgraph.toml")).unwrap();
            std::os::unix::fs::symlink(&target, root.path().join(".depgraph.toml")).unwrap();
            assert!(!verify_inputs_against_preflight_witness(
                root.path(),
                None,
                &witness
            ));
        }
    }
}
