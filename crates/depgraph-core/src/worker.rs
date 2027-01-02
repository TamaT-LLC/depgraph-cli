use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    future::Future,
    io::{BufWriter, Cursor, Read, Write},
    ops::Range,
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use depgraph_protocol::{
    COMPACT_EVIDENCE_ENCODING_V1, COMPACT_EVIDENCE_REQUEST_ENV, CompactEvidenceDecoder,
    CompletenessLevel, EvidenceKind, MAX_EVENT_LINE_BYTES, Phase, Precision, ProtocolError,
    ProtocolEvent, ProtocolValidator, ResolutionStatus, ValidatedDelta, ValidatedProtocol,
    WorkerDeltaRequest, validate_delta_ndjson, validate_semantic_contract,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{ChildStderr, ChildStdout, Command},
    time::timeout,
};
use walkdir::WalkDir;

mod arriving;
mod events;
mod kept;
mod stream;
pub(crate) use arriving::{ArrivingEvents, LargeStreams};
pub use events::WorkerEvents;
pub(crate) use events::{AcceptedEvent, EncodedEvent, encoded_event_name};
use events::{AcceptedEvents, EventPreparation, PreparedEvent};
pub(crate) use kept::{KeptWorker, KeptWorkers};
use kept::{UNIT_REQUESTS_ENV, UNIT_REQUESTS_ON_STDIN, UnitOutput, WorkerProcess, send_request};

use crate::{
    BOUNDED_QUERY_RELEASE_SMOKE_FIXTURE_PATH, BOUNDED_QUERY_RELEASE_SMOKE_QUERY,
    RUST_SYSROOT_COMPONENT_NAME, RUST_SYSROOT_COMPONENT_ROOT, RUST_SYSROOT_COMPONENT_VERSION,
    RUST_SYSROOT_LICENSE_EXPRESSION, ReleaseCompatibilityHealth,
    cache::{RuntimeVersionCache, ToolFingerprintMemo},
    cancellation::CancellationToken,
    config::{ProfileConfig, ScanConfig},
    repository_inventory::{
        build_repository_file_inventory, with_inventory_filter, write_repository_inventory_file,
        write_worker_inventory_file,
    },
    validate_cross_language_worker_protocol, verify_release_compatibility,
};

// Entry points called from this file's own runtime code (delta parsing / validation dispatch).
use crate::worker_web_semantic::{
    WebFrameworkCompletenessState, WebFrameworkSemanticState, WebSemanticCapability,
    discard_web_definition_delta, discard_web_framework_delta, is_web_definition_relation_kind,
    is_web_framework_semantic_delta_event, is_web_framework_semantic_node,
    is_web_framework_semantic_site_kind, is_web_semantic_delta_event,
    is_web_semantic_dependency_edge_kind, is_web_semantic_dependency_site_kind,
    record_web_rejected_site_closure, semantic_contract_failure_is_framework,
    validate_web_definition_graph, validate_web_framework_semantic_graph,
    web_definition_profile_ready, web_framework_completeness_state, web_framework_semantic_state,
    web_semantic_capability,
};
// Contract-string constants referenced only by worker::tests (kept visible to `super::*` there
// without editing every call site in worker/tests.rs; unused outside cfg(test) builds).
#[cfg(test)]
use crate::worker_web_semantic::{
    TYPESCRIPT_ANALYSIS_MODE_DEFINITION_GRAPH, TYPESCRIPT_ANALYSIS_MODE_IMPORT_TYPE_CALL_GRAPH,
    TYPESCRIPT_ANALYSIS_MODE_IMPORT_TYPE_GRAPH, TYPESCRIPT_ANALYSIS_MODE_PROPERTY,
    TYPESCRIPT_CLOSED_LOCAL_CALL_FLOW_ALGORITHM,
    TYPESCRIPT_CLOSED_LOCAL_FRESH_INSTANCE_FLOW_ALGORITHM, TYPESCRIPT_DEFINITION_STATUS_PROPERTY,
    TYPESCRIPT_MAX_TYPE_DESCRIPTOR_CHARS, TYPESCRIPT_PROJECT_STATUS_PROPERTY,
    TYPESCRIPT_SEMANTIC_BACKEND, TYPESCRIPT_SEMANTIC_CALL_SITE_COUNT_PROPERTY,
    TYPESCRIPT_SEMANTIC_EMISSION_DEFINITION_GRAPH_V1,
    TYPESCRIPT_SEMANTIC_EMISSION_IMPORT_TYPE_CALL_GRAPH_V1,
    TYPESCRIPT_SEMANTIC_EMISSION_IMPORT_TYPE_CALL_GRAPH_V2,
    TYPESCRIPT_SEMANTIC_EMISSION_IMPORT_TYPE_GRAPH_V1, TYPESCRIPT_SEMANTIC_EMISSION_PROPERTY,
    TYPESCRIPT_SEMANTIC_EXTRACTOR, TYPESCRIPT_SEMANTIC_SITE_COUNT_PROPERTY,
    TYPESCRIPT_TYPECHECKER_STATUS_PROPERTY, WEB_FRAMEWORK_COMPLETENESS_CAPABILITY_PROPERTY,
    WEB_FRAMEWORK_COMPLETENESS_CAPABILITY_V1, WEB_FRAMEWORK_COMPLETENESS_ISSUE_COUNT_PROPERTY,
    WEB_FRAMEWORK_COMPLETENESS_LEDGER_PROPERTY, WEB_FRAMEWORK_COMPLETENESS_STATUS_PROPERTY,
    WEB_FRAMEWORK_SEMANTIC_CAPABILITY_PROPERTY, WEB_FRAMEWORK_SEMANTIC_CAPABILITY_V1,
    WEB_FRAMEWORK_SEMANTIC_EDGE_COUNT_PROPERTY, WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION,
    WEB_FRAMEWORK_SEMANTIC_EXTRACTOR_VERSION_PROPERTY, WEB_FRAMEWORK_SEMANTIC_NODE_COUNT_PROPERTY,
    WEB_FRAMEWORK_SEMANTIC_SITE_COUNT_PROPERTY, WEB_FRAMEWORK_SEMANTIC_STATUS_PROPERTY,
};

pub(crate) const RUST_BACKEND_KIND: &str = "rust-analyzer-library";
pub(crate) const RUST_BACKEND_VERSION: &str = "0.0.373";
pub(crate) const RUST_BACKEND_REVISION: &str = "93f48034d8e96a3428438ad77da548025550bf84";
pub(crate) const RUST_BACKEND_SALSA_VERSION: &str = "0.28.7";
const RUST_RELEASE_GATE_ENV: &str = "DEPGRAPH_RUST_RELEASE_GATE";
const RUST_SYSROOT_ROOT_ENV: &str = "DEPGRAPH_RUST_SYSROOT_ROOT";
const RUST_RELEASE_GATE_PENDING: &str = "release-gate-pending";
const RUST_RELEASE_GATE_VERIFIED: &str = "release-gate-verified";
const TYPESCRIPT_RELEASE_GATE_ENV: &str = "DEPGRAPH_TYPESCRIPT_RELEASE_GATE";
/// Scan-scoped Go build cache the package loader shares across the
/// package-scoped units of one scan (read by `depgraph-go-worker`).
pub(crate) const GO_BUILD_CACHE_ENV: &str = "DEPGRAPH_GO_BUILD_CACHE";
/// Scan-scoped directory in which the Web units of one scan share the
/// preparation of the context files they have in common (read by the Web worker).
pub(crate) const WEB_SCAN_CACHE_ENV: &str = "DEPGRAPH_WEB_SCAN_CACHE";
const TYPESCRIPT_RELEASE_GATE_PROPERTY: &str = "typescript_release_gate";
const TYPESCRIPT_RELEASE_GATE_PENDING: &str = "release-gate-pending";
const TYPESCRIPT_RELEASE_GATE_VERIFIED: &str = "release-gate-verified";
pub(crate) const TYPESCRIPT_COMPILER_VERSION: &str = "7.0.2";
const WEB_RUNTIME_REQUIREMENT: &str = "Node.js >=24.0.0";
const PROTOCOL_SCHEMA_PATH: &str = "schemas/depgraph-protocol-v1.schema.json";
const PROJECT_LICENSE_EXPRESSION: &str = "MIT OR Apache-2.0";
const PROJECT_LICENSE_PATHS: [&str; 2] = ["LICENSE-APACHE", "LICENSE-MIT"];
const WEB_SEMANTIC_CAPABILITIES: &[&str] = &[
    "analysis-lockfile-witness-v1",
    "analysis-source-batch-v1",
    "astro-component-render-hydration-v1",
    "framework-semantic-completeness-v1",
    "framework-semantic-graph-v1",
    "next-route-component-boundary-v1",
    "tanstack-router-typed-route-v1",
    "tanstack-start-rpc-middleware-v1",
    "typescript-definition-import-type-call-graph-v2",
    "worker-delta-v1",
];
const WEB_SEMANTIC_RUNTIME_COMPONENTS: &[&str] = &[
    "astro-parser-wasm@4.0.0",
    "typescript-native-compiler@7.0.2",
];
const WEB_SEMANTIC_RUNTIME_ARTIFACTS: &[&str] = &[];
const WEB_RUNTIME_ARTIFACT_PATHS: &[&str] = &[
    "libexec/next-build-adapter.mjs",
    "libexec/astro-build-integration.mjs",
    "libexec/tanstack-router-build-observer.mjs",
    "libexec/tanstack-start-build-observer.mjs",
    "libexec/depgraph-web-build-evidence.mjs",
    "libexec/depgraph-runtime-collector.mjs",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdapterKind {
    Rust,
    Go,
    Web,
}

impl AdapterKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Web => "web",
        }
    }

    pub(crate) fn from_name(value: &str) -> Option<Self> {
        match value {
            "rust" => Some(Self::Rust),
            "go" => Some(Self::Go),
            "web" => Some(Self::Web),
            _ => None,
        }
    }

    pub(crate) fn env_override(self) -> &'static str {
        match self {
            Self::Rust => "DEPGRAPH_RUST_WORKER",
            Self::Go => "DEPGRAPH_GO_WORKER",
            Self::Web => "DEPGRAPH_WEB_WORKER",
        }
    }
}

/// 分割計画に対応するアダプタと、全体を一括処理する Python を区別する。
pub mod repository {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum AdapterKind {
        Scheduled(super::AdapterKind),
        Python,
    }

    impl AdapterKind {
        pub fn name(self) -> &'static str {
            match self {
                Self::Scheduled(adapter) => adapter.name(),
                Self::Python => "python",
            }
        }
    }

    impl From<super::AdapterKind> for AdapterKind {
        fn from(adapter: super::AdapterKind) -> Self {
            Self::Scheduled(adapter)
        }
    }

    impl PartialEq<super::AdapterKind> for AdapterKind {
        fn eq(&self, other: &super::AdapterKind) -> bool {
            *self == Self::Scheduled(*other)
        }
    }
}

use repository::AdapterKind as RepositoryAdapter;

/// Whether the core asks this adapter's worker for the `compact-evidence-v1`
/// encoding of a full scan stream, and so decodes that encoding (#578).
///
/// The request travels in the environment: a worker that does not know the
/// encoding ignores it and writes the full encoding, which the decoder passes
/// through unchanged. Only the Rust worker implements the encoding.
fn requests_compact_evidence(adapter: &str) -> bool {
    adapter == AdapterKind::Rust.name()
}

pub(crate) fn worker_capabilities(handshake: &str) -> Vec<String> {
    let Some((_, details)) = handshake.split_once(" (protocol ") else {
        return Vec::new();
    };
    let Some(details) = details.strip_suffix(')') else {
        return Vec::new();
    };
    let mut fields = details
        .split(';')
        .filter_map(|field| field.trim().strip_prefix("capabilities "));
    let Some(value) = fields.next() else {
        return Vec::new();
    };
    if fields.next().is_some() {
        return Vec::new();
    }
    let capabilities = value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if capabilities.is_empty()
        || capabilities.windows(2).any(|pair| pair[0] >= pair[1])
        || value.split(',').count() != capabilities.len()
    {
        return Vec::new();
    }
    capabilities
}

#[derive(Debug, Clone)]
pub struct WorkerSpec<A = AdapterKind> {
    pub adapter: A,
    pub program: OsString,
    pub leading_args: Vec<OsString>,
    pub display: String,
    pub artifact_path: PathBuf,
    pub runtime_requirement: Option<String>,
    pub expected_version: Option<String>,
    pub(crate) release_attested: bool,
    pub(crate) attested_rust_sysroot: Option<PathBuf>,
}

#[derive(Debug)]
pub struct WorkerOutput<A = AdapterKind> {
    pub adapter: A,
    pub events: WorkerEvents,
    pub stderr: String,
    pub stderr_truncated: bool,
    pub error: Option<String>,
    pub(crate) failure_kind: Option<WorkerFailureKind>,
    pub security_violation: bool,
    /// Peak resident memory of the worker process tree the memory watch
    /// sampled, in bytes: the measure the worker memory budget is enforced
    /// against.  `None` when the worker was replayed from a checkpoint, failed
    /// before it started, or exited before the first sample.
    pub peak_memory_bytes: Option<u64>,
}

impl<A> WorkerOutput<A> {
    /// The output of a worker that wrote nothing.
    pub(crate) fn empty(adapter: A) -> Self {
        Self {
            adapter,
            events: WorkerEvents::default(),
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        }
    }
}

impl<A: Copy + Into<RepositoryAdapter>> WorkerOutput<A> {
    /// The output without its events, of a worker that did not fail.
    pub(crate) fn without_events(&self) -> WorkerOutput<RepositoryAdapter> {
        WorkerOutput {
            stderr: self.stderr.clone(),
            stderr_truncated: self.stderr_truncated,
            ..WorkerOutput::empty(self.adapter.into())
        }
    }
}

impl WorkerOutput {
    /// The memory that the output holds, without its small fixed part.
    pub(crate) fn memory_bytes(&self) -> usize {
        self.events.memory_bytes() + self.log_bytes()
    }

    /// The part of the memory that stays when the events are in a file.
    pub(crate) fn log_bytes(&self) -> usize {
        self.stderr.len() + self.error.as_ref().map_or(0, String::len)
    }

    /// Moves the events to a private file. They stay if that fails.
    pub(crate) fn spill_events(&mut self) -> Result<tempfile::NamedTempFile> {
        let file = self.events.spill()?;
        self.events = WorkerEvents::default();
        Ok(file)
    }

    pub(crate) fn restore_events(&mut self, file: tempfile::NamedTempFile) -> Result<()> {
        self.events = WorkerEvents::unspill(file)?;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct WorkerDeltaOutput {
    pub adapter: AdapterKind,
    pub delta: Option<ValidatedDelta>,
    pub stderr: String,
    pub stderr_truncated: bool,
    pub error: Option<String>,
    pub(crate) failure_kind: Option<WorkerFailureKind>,
    pub security_violation: bool,
}

#[derive(Debug)]
struct WorkerExecution {
    events: WorkerEvents,
    delta: Option<ValidatedDelta>,
    stderr: String,
    stderr_truncated: bool,
    error: Option<String>,
    failure_kind: Option<WorkerFailureKind>,
    security_violation: bool,
    peak_memory_bytes: Option<u64>,
    /// `failure_kind` may name another failure that comes first.
    exceeded_output_limit: bool,
    /// The worker, when it waits for another unit.
    kept_worker: Option<KeptWorker>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WorkerFailureKind {
    Timeout,
    MemoryLimit,
    Cancelled,
    MalformedProtocol,
    OutputLimit,
    NonzeroExit,
    /// A Rust panic or an abort. It is reported as a nonzero exit.
    Crash,
    IncompleteProtocol,
    TaskPanic,
    Launch,
    Other,
}

impl WorkerFailureKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::MemoryLimit => "memory-limit",
            Self::Cancelled => "cancelled",
            Self::MalformedProtocol => "malformed-protocol",
            Self::OutputLimit => "output-limit",
            Self::NonzeroExit | Self::Crash => "nonzero-exit",
            Self::IncompleteProtocol => "incomplete-protocol",
            Self::TaskPanic => "task-panic",
            Self::Launch => "launch",
            Self::Other => "other",
        }
    }
}

/// Whether a process ended with a Rust panic or, as a stack overflow does,
/// with an abort. A kill from outside, such as an out-of-memory kill, is not a
/// crash of the program.
fn is_crash(status: std::process::ExitStatus) -> bool {
    const PANIC_EXIT_CODE: i32 = 101;
    #[cfg(unix)]
    if std::os::unix::process::ExitStatusExt::signal(&status) == Some(libc::SIGABRT) {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{STATUS_STACK_BUFFER_OVERRUN, STATUS_STACK_OVERFLOW};
        // `abort` ends a process with the fast-fail status.
        if [STATUS_STACK_BUFFER_OVERRUN, STATUS_STACK_OVERFLOW]
            .map(Some)
            .contains(&status.code())
        {
            return true;
        }
    }
    status.code() == Some(PANIC_EXIT_CODE)
}

fn select_worker_failure_kind(kinds: &[WorkerFailureKind]) -> Option<WorkerFailureKind> {
    const PRECEDENCE: &[WorkerFailureKind] = &[
        WorkerFailureKind::Timeout,
        WorkerFailureKind::MemoryLimit,
        WorkerFailureKind::Cancelled,
        WorkerFailureKind::NonzeroExit,
        WorkerFailureKind::Crash,
        WorkerFailureKind::OutputLimit,
        WorkerFailureKind::MalformedProtocol,
        WorkerFailureKind::IncompleteProtocol,
        WorkerFailureKind::TaskPanic,
        WorkerFailureKind::Launch,
        WorkerFailureKind::Other,
    ];
    PRECEDENCE
        .iter()
        .copied()
        .find(|candidate| kinds.contains(candidate))
}

pub fn detect_adapters(root: &Path, _follow_symlinks: bool) -> Result<Vec<RepositoryAdapter>> {
    let inventory = build_repository_file_inventory(root)?;
    Ok(detect_adapters_from_paths(&inventory.paths))
}

pub(crate) fn detect_adapters_from_paths(paths: &[String]) -> Vec<RepositoryAdapter> {
    let mut detected = BTreeSet::new();
    for relative in paths {
        let name = relative.rsplit('/').next().unwrap_or(relative.as_str());
        match name {
            "Cargo.toml" => {
                detected.insert(RepositoryAdapter::Scheduled(AdapterKind::Rust));
            }
            "go.mod" | "go.work" => {
                detected.insert(RepositoryAdapter::Scheduled(AdapterKind::Go));
            }
            "package.json" => {
                detected.insert(RepositoryAdapter::Scheduled(AdapterKind::Web));
            }
            _ if is_python_input(relative) => {
                detected.insert(RepositoryAdapter::Python);
            }
            _ => {}
        }
    }
    detected.into_iter().collect()
}

fn is_python_input(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    (name.ends_with(".py")
        || name.ends_with(".pyi")
        || matches!(name, "pyproject.toml" | "setup.cfg")
        || (name.starts_with("requirements") && name.ends_with(".txt")))
        && !relative.split('/').any(|part| {
            matches!(
                part,
                "dist" | "build" | ".venv" | "venv" | ".tox" | "__pycache__"
            )
        })
}

/// Set once by a packaged release executable before it locates any worker.
/// It is never cleared, so a process that set it stays fail-closed.
static RELEASE_MANIFEST_REQUIRED: AtomicBool = AtomicBool::new(false);

/// Requires a release manifest for every later worker and Web build runtime
/// lookup in this process. Without a manifest, those lookups stop with a
/// security policy violation instead of reading the development override
/// variables or the source checkout. The packaged `depgraph` binary calls this
/// at the start of `main`; there is no way to turn the requirement off again.
pub fn require_release_manifest() {
    RELEASE_MANIFEST_REQUIRED.store(true, Ordering::SeqCst);
}

/// Whether [`require_release_manifest`] has been called in this process.
pub fn release_manifest_required() -> bool {
    RELEASE_MANIFEST_REQUIRED.load(Ordering::SeqCst)
}

const PYTHON_FLAGS: [&str; 3] = ["-I", "-B", "-S"];
pub(crate) const PYTHON_SOURCE: &str =
    include_str!("../../../workers/python/depgraph_python_worker.py");

pub(crate) fn locate_python_worker() -> Result<WorkerSpec<RepositoryAdapter>> {
    if !cfg!(unix) {
        bail!("python worker requires POSIX");
    }
    let executable = canonical_current_executable()?;
    let directory = executable
        .parent()
        .context("missing executable directory")?;
    let mut leading_args = PYTHON_FLAGS.map(OsString::from).to_vec();
    // 配布版は検証済みの実行ファイルに埋め込んだソースだけを使う。
    // 開発版でも対象リポジトリからスクリプトを自動で読み込まない。
    let script = if let Some(manifest) = release_manifest_path(directory) {
        locate_verified_bundled_workers_for_executable(&manifest, Some(&executable))
            .context("security policy violation: bundled release verification failed")?;
        None
    } else {
        deny_missing_release_manifest(release_manifest_required(), directory)?;
        std::env::var_os("DEPGRAPH_PYTHON_WORKER")
    };
    let artifact_path = if let Some(script) = script {
        let path = PathBuf::from(script)
            .canonicalize()
            .context("DEPGRAPH_PYTHON_WORKER does not name a readable worker")?;
        if !path.is_file() {
            bail!("DEPGRAPH_PYTHON_WORKER does not name a regular file");
        }
        leading_args.push(path.as_os_str().to_owned());
        path
    } else {
        leading_args.extend(["-c".into(), PYTHON_SOURCE.into()]);
        executable
    };
    Ok(WorkerSpec {
        adapter: RepositoryAdapter::Python,
        program: "python3".into(),
        leading_args,
        display: "depgraph-python-worker".into(),
        artifact_path,
        runtime_requirement: None,
        expected_version: None,
        release_attested: false,
        attested_rust_sysroot: None,
    })
}

pub(crate) async fn preflight_python_worker(
    root: &Path,
    cancellation: &CancellationToken,
) -> Result<WorkerSpec<RepositoryAdapter>> {
    let spec = locate_python_worker()?;
    validate_worker_root_confinement(&spec, root)?;
    let version =
        probe_toolchain_version_with_cancellation("python3", "--version", root, cancellation)
            .await?;
    if !version
        .strip_prefix("Python ")
        .and_then(parse_version_triplet)
        .is_some_and(|(major, minor, _)| major == 3 && minor >= 11)
    {
        bail!("python worker requires Python 3.11 or later");
    }
    Ok(spec)
}

pub fn locate_worker(adapter: AdapterKind) -> Result<WorkerSpec> {
    let executable = canonical_current_executable()?;
    locate_worker_for_executable(adapter, &executable)
}

/// Resolves all requested workers in one preflight pass, verifying a packaged
/// release bundle at most once even when multiple adapters are active.
pub(crate) fn locate_workers(
    adapters: impl IntoIterator<Item = AdapterKind>,
) -> Vec<(AdapterKind, Result<WorkerSpec>)> {
    let adapters = adapters.into_iter().collect::<Vec<_>>();
    if adapters.is_empty() {
        return Vec::new();
    }
    let executable = match canonical_current_executable() {
        Ok(executable) => executable,
        Err(error) => {
            let detail = format!("{error:#}");
            return adapters
                .into_iter()
                .map(|adapter| (adapter, Err(anyhow::anyhow!("{detail}"))))
                .collect();
        }
    };
    locate_workers_for_executable_with_policy(&adapters, &executable, release_manifest_required())
}

fn locate_workers_for_executable_with_policy(
    adapters: &[AdapterKind],
    executable: &Path,
    release_manifest_required: bool,
) -> Vec<(AdapterKind, Result<WorkerSpec>)> {
    let executable_dir = executable.parent().unwrap_or(Path::new("."));
    if let Some(manifest_path) = release_manifest_path(executable_dir) {
        return match locate_verified_bundled_workers_for_executable(
            &manifest_path,
            Some(executable),
        )
        .context("security policy violation: bundled release verification failed")
        {
            Ok(mut bundled) => adapters
                .iter()
                .copied()
                .map(|adapter| {
                    let result = bundled.remove(&adapter).with_context(|| {
                        format!(
                            "security policy violation: release manifest has no {} worker",
                            adapter.name()
                        )
                    });
                    (adapter, result)
                })
                .collect(),
            Err(error) => {
                let detail = format!("{error:#}");
                adapters
                    .iter()
                    .copied()
                    .map(|adapter| (adapter, Err(anyhow::anyhow!("{detail}"))))
                    .collect()
            }
        };
    }
    if let Err(error) = deny_missing_release_manifest(release_manifest_required, executable_dir) {
        let detail = format!("{error:#}");
        return adapters
            .iter()
            .copied()
            .map(|adapter| (adapter, Err(anyhow::anyhow!("{detail}"))))
            .collect();
    }
    adapters
        .iter()
        .copied()
        .map(|adapter| {
            (
                adapter,
                locate_dev_worker_for_executable(adapter, executable_dir),
            )
        })
        .collect()
}

fn locate_worker_for_executable(adapter: AdapterKind, executable: &Path) -> Result<WorkerSpec> {
    locate_worker_for_executable_with_policy(adapter, executable, release_manifest_required())
}

fn locate_worker_for_executable_with_policy(
    adapter: AdapterKind,
    executable: &Path,
    release_manifest_required: bool,
) -> Result<WorkerSpec> {
    let executable_dir = executable.parent().unwrap_or(Path::new("."));
    if let Some(manifest_path) = release_manifest_path(executable_dir) {
        return locate_verified_bundled_worker_for_executable(
            adapter,
            &manifest_path,
            Some(executable),
        )
        .context("security policy violation: bundled release verification failed");
    }
    deny_missing_release_manifest(release_manifest_required, executable_dir)?;
    locate_dev_worker_for_executable(adapter, executable_dir)
}

fn locate_dev_worker_for_executable(
    adapter: AdapterKind,
    executable_dir: &Path,
) -> Result<WorkerSpec> {
    // Overrides are a development/test affordance. Packaged installations
    // always have a release manifest and therefore take the verified branch
    // above before consulting process environment.
    if let Some(override_path) = std::env::var_os(adapter.env_override()) {
        let override_path = PathBuf::from(override_path)
            .canonicalize()
            .with_context(|| {
                format!("{} does not name a readable worker", adapter.env_override())
            })?;
        return Ok(worker_spec_from_path(adapter, override_path, None));
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let binary_name = match adapter {
        AdapterKind::Rust => executable_name("depgraph-rust-worker"),
        AdapterKind::Go => executable_name("depgraph-go-worker"),
        AdapterKind::Web => "depgraph-web-worker.mjs".to_owned(),
    };
    let mut candidates = vec![
        executable_dir.join(&binary_name),
        executable_dir.join("../libexec").join(&binary_name),
    ];
    match adapter {
        AdapterKind::Rust => candidates.push(repo_root.join("target/debug").join(&binary_name)),
        AdapterKind::Go => candidates.push(repo_root.join("workers/go/bin").join(&binary_name)),
        AdapterKind::Web => {
            candidates.push(repo_root.join("workers/web/dist/worker.mjs"));
            candidates.push(repo_root.join("workers/web/dist/index.mjs"));
        }
    }
    if let Some(path) = candidates.into_iter().find(|path| path.is_file()) {
        let requirement = (adapter == AdapterKind::Web).then(|| WEB_RUNTIME_REQUIREMENT.to_owned());
        return Ok(worker_spec_from_path(adapter, path, requirement));
    }
    bail!(
        "{} worker is unavailable; set {} or build the bundled worker",
        adapter.name(),
        adapter.env_override()
    )
}

pub(crate) fn locate_web_build_runtime(file_name: &str, root: &Path) -> Result<PathBuf> {
    let executable = canonical_current_executable()?;
    locate_web_build_runtime_for_executable(file_name, root, &executable)
}

fn locate_web_build_runtime_for_executable(
    file_name: &str,
    root: &Path,
    executable: &Path,
) -> Result<PathBuf> {
    locate_web_build_runtime_for_executable_with_policy(
        file_name,
        root,
        executable,
        release_manifest_required(),
    )
}

fn locate_web_build_runtime_for_executable_with_policy(
    file_name: &str,
    root: &Path,
    executable: &Path,
    release_manifest_required: bool,
) -> Result<PathBuf> {
    if file_name.contains('/') || file_name.contains('\\') || !file_name.ends_with(".mjs") {
        bail!("security policy violation: invalid Web build runtime artifact name");
    }
    let executable_dir = executable.parent().unwrap_or(Path::new("."));
    if let Some(manifest_path) = release_manifest_path(executable_dir) {
        // Verify the complete compatibility unit and the running core before
        // selecting a build-only runtime artifact from the same manifest.
        locate_verified_bundled_worker_for_executable(
            AdapterKind::Web,
            &manifest_path,
            Some(executable),
        )
        .context("security policy violation: bundled release verification failed")?;
        let release_root = verified_release_root(&manifest_path)?;
        let manifest: BundledManifest = serde_json::from_slice(&std::fs::read(&manifest_path)?)
            .context("security policy violation: invalid release manifest")?;
        let expected_runtime_paths = WEB_RUNTIME_ARTIFACT_PATHS
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let declared_runtime_paths = manifest
            .runtime_artifacts
            .iter()
            .map(|artifact| artifact.path.as_str())
            .collect::<BTreeSet<_>>();
        if declared_runtime_paths != expected_runtime_paths
            || manifest.runtime_artifacts.len() != expected_runtime_paths.len()
        {
            bail!(
                "security policy violation: Web build runtime attestation is incomplete or unknown"
            );
        }
        let expected_path = format!("libexec/{file_name}");
        let artifact = manifest
            .runtime_artifacts
            .iter()
            .find(|artifact| artifact.path == expected_path)
            .with_context(|| {
                format!(
                    "security policy violation: release manifest has no required Web build runtime {expected_path}"
                )
            })?;
        return verify_bundled_artifact(&release_root, artifact, "Web build runtime artifact");
    }
    deny_missing_release_manifest(release_manifest_required, executable_dir)?;
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let candidate = repo_root.join("workers/web/dist").join(file_name);
    let candidate = candidate.canonicalize().with_context(|| {
        format!("Web build runtime {file_name} is unavailable; build the Web worker")
    })?;
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if candidate.starts_with(canonical_root) || !candidate.is_file() {
        bail!("security policy violation: Web build runtime is inside the project root");
    }
    Ok(candidate)
}

fn canonical_current_executable() -> Result<PathBuf> {
    let executable = std::env::current_exe().context("failed to locate depgraph executable")?;
    crate::canonicalize_executable(&executable, "depgraph executable")
}

#[derive(Debug, Deserialize)]
struct BundledManifest {
    release_version: String,
    protocol_version: String,
    schema_version: String,
    compatibility: ReleaseCompatibilityHealth,
    target: String,
    license_expression: String,
    project_licenses: Vec<BundledArtifact>,
    core: BundledArtifact,
    /// Release companions that run the core service in their own process
    /// (the MCP server answers `doctor_get`, and the operation runner executes
    /// MCP-submitted scans). Either may be the running executable that
    /// locates workers; see `verify_running_release_executable`.
    #[serde(default)]
    mcp_server: Option<BundledArtifact>,
    #[serde(default)]
    operation_runner: Option<BundledArtifact>,
    schema: BundledArtifact,
    query_fixture: BundledArtifact,
    cross_language_fixture: BundledArtifact,
    cross_language_schemas: Vec<BundledArtifact>,
    #[serde(default)]
    runtime_artifacts: Vec<BundledArtifact>,
    #[serde(default)]
    runtime_components: Vec<BundledRuntimeComponent>,
    #[serde(default)]
    runtime_requirements: std::collections::BTreeMap<String, String>,
    workers: Vec<BundledWorker>,
}

#[derive(Debug, Deserialize)]
struct BundledArtifact {
    path: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct BundledRuntimeComponent {
    name: String,
    version: String,
    kind: BundledRuntimeComponentKind,
    root: String,
    entrypoint: Option<String>,
    license: String,
    sha256: String,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum BundledRuntimeComponentKind {
    ExecutableTree,
    DataTree,
}

impl BundledRuntimeComponentKind {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "executable-tree" => Ok(Self::ExecutableTree),
            "data-tree" => Ok(Self::DataTree),
            _ => bail!("security policy violation: unsupported runtime component kind {value}"),
        }
    }
}

#[derive(Debug, Deserialize)]
struct BundledWorker {
    adapter: String,
    version: String,
    #[serde(default)]
    backend: Option<BundledWorkerBackend>,
    #[serde(default)]
    semantic: Option<BundledWebSemanticAttestation>,
    #[serde(flatten)]
    artifact: BundledArtifact,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundledWorkerBackend {
    kind: String,
    version: String,
    revision: String,
    salsa_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundledWebSemanticAttestation {
    typescript_version: String,
    capabilities: Vec<String>,
    runtime_components: Vec<String>,
    runtime_artifacts: Vec<String>,
}

fn release_manifest_path(executable_dir: &Path) -> Option<PathBuf> {
    let mut candidates = vec![executable_dir.join("release-manifest.json")];
    if let Some(release_root) = executable_dir.parent() {
        candidates.push(release_root.join("release-manifest.json"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

/// Stops a lookup that found no release manifest when the process requires
/// one or the executable sits in a packaged `bin/` + `libexec/` layout.
fn deny_missing_release_manifest(
    release_manifest_required: bool,
    executable_dir: &Path,
) -> Result<()> {
    if release_manifest_required || looks_like_packaged_layout(executable_dir) {
        bail!("security policy violation: packaged installation is missing release-manifest.json");
    }
    Ok(())
}

fn looks_like_packaged_layout(executable_dir: &Path) -> bool {
    executable_dir.file_name().is_some_and(|name| name == "bin")
        && executable_dir.join("../libexec").is_dir()
}

#[cfg(test)]
fn locate_verified_bundled_worker(
    adapter: AdapterKind,
    manifest_path: &Path,
) -> Result<WorkerSpec> {
    locate_verified_bundled_worker_for_executable(adapter, manifest_path, None)
}

fn locate_verified_bundled_worker_for_executable(
    adapter: AdapterKind,
    manifest_path: &Path,
    expected_executable: Option<&Path>,
) -> Result<WorkerSpec> {
    let mut workers =
        locate_verified_bundled_workers_for_executable(manifest_path, expected_executable)?;
    workers.remove(&adapter).with_context(|| {
        format!(
            "security policy violation: release manifest has no {} worker",
            adapter.name()
        )
    })
}

fn locate_verified_bundled_workers_for_executable(
    manifest_path: &Path,
    expected_executable: Option<&Path>,
) -> Result<BTreeMap<AdapterKind, WorkerSpec>> {
    let release_root = verified_release_root(manifest_path)?;
    let raw = std::fs::read_to_string(manifest_path).with_context(|| {
        format!(
            "security policy violation: failed to read {}",
            manifest_path.display()
        )
    })?;
    let manifest: BundledManifest = serde_json::from_str(&raw).with_context(|| {
        format!(
            "security policy violation: invalid release manifest {}",
            manifest_path.display()
        )
    })?;
    if manifest.release_version != env!("CARGO_PKG_VERSION") {
        bail!(
            "security policy violation: release manifest version {} does not match core version {}",
            manifest.release_version,
            env!("CARGO_PKG_VERSION")
        );
    }
    if manifest.protocol_version != "1.0" {
        bail!(
            "security policy violation: release manifest protocol {} is incompatible with core protocol 1.0",
            manifest.protocol_version
        );
    }
    verify_release_compatibility(&manifest.compatibility)
        .context("security policy violation: release manifest compatibility is incompatible")?;
    if manifest.schema_version != "1.0" || manifest.target.trim().is_empty() {
        bail!(
            "security policy violation: release manifest has an incompatible schema or empty target"
        );
    }
    if manifest.license_expression != PROJECT_LICENSE_EXPRESSION {
        bail!(
            "security policy violation: release manifest project license expression must be {PROJECT_LICENSE_EXPRESSION}"
        );
    }
    if manifest.project_licenses.len() != PROJECT_LICENSE_PATHS.len() {
        bail!(
            "security policy violation: release manifest must contain exactly the project license files"
        );
    }
    let project_licenses = manifest
        .project_licenses
        .iter()
        .map(|artifact| (artifact.path.as_str(), artifact))
        .collect::<std::collections::BTreeMap<_, _>>();
    if project_licenses.len() != PROJECT_LICENSE_PATHS.len() {
        bail!(
            "security policy violation: release manifest contains a duplicate project license path"
        );
    }
    for path in PROJECT_LICENSE_PATHS {
        let artifact = project_licenses.get(path).with_context(|| {
            format!("security policy violation: release manifest is missing project license {path}")
        })?;
        verify_bundled_artifact(&release_root, artifact, "project license")?;
    }

    let expected_core_path = format!("bin/{}", executable_name("depgraph"));
    if manifest.core.path != expected_core_path {
        bail!(
            "security policy violation: release manifest core path does not match {expected_core_path}"
        );
    }
    if manifest.schema.path != PROTOCOL_SCHEMA_PATH {
        bail!(
            "security policy violation: release manifest schema path does not match {PROTOCOL_SCHEMA_PATH}"
        );
    }
    let core = verify_bundled_artifact(&release_root, &manifest.core, "core executable")?;
    if let Some(expected) = expected_executable {
        verify_running_release_executable(&release_root, &manifest, &core, expected)?;
    }
    verify_bundled_artifact(&release_root, &manifest.schema, "protocol schema")?;
    if manifest.query_fixture.path != BOUNDED_QUERY_RELEASE_SMOKE_FIXTURE_PATH
        || format!("sha256:{}", manifest.query_fixture.sha256)
            != manifest.compatibility.bounded_query.fixture_sha256
    {
        bail!(
            "security policy violation: release manifest bounded query fixture identity is incompatible"
        );
    }
    let query_fixture = verify_bundled_artifact(
        &release_root,
        &manifest.query_fixture,
        "bounded query fixture",
    )?;
    if std::fs::read_to_string(query_fixture)? != BOUNDED_QUERY_RELEASE_SMOKE_QUERY {
        bail!(
            "security policy violation: bounded query fixture differs from the compiled contract"
        );
    }
    let cross_language_contract = crate::cross_language_release_compatibility_contract();
    if manifest.cross_language_fixture.path != cross_language_contract.fixture_path
        || format!("sha256:{}", manifest.cross_language_fixture.sha256)
            != cross_language_contract.fixture_sha256
    {
        bail!(
            "security policy violation: release manifest cross-language fixture identity is incompatible"
        );
    }
    let cross_language_fixture = verify_bundled_artifact(
        &release_root,
        &manifest.cross_language_fixture,
        "cross-language fixture",
    )?;
    if std::fs::read_to_string(cross_language_fixture)?
        != crate::CROSS_LANGUAGE_RELEASE_SMOKE_FIXTURE
    {
        bail!(
            "security policy violation: cross-language fixture differs from the compiled contract"
        );
    }
    let declared_cross_language_schemas = manifest
        .cross_language_schemas
        .iter()
        .map(|artifact| (artifact.path.as_str(), artifact))
        .collect::<std::collections::BTreeMap<_, _>>();
    if declared_cross_language_schemas.len() != cross_language_contract.schemas.len()
        || manifest.cross_language_schemas.len() != cross_language_contract.schemas.len()
    {
        bail!(
            "security policy violation: release manifest cross-language schema closure is incomplete"
        );
    }
    for schema in cross_language_contract.schemas {
        let artifact = declared_cross_language_schemas
            .get(schema.path.as_str())
            .with_context(|| {
                format!(
                    "security policy violation: release manifest is missing cross-language schema {}",
                    schema.path
                )
            })?;
        if format!("sha256:{}", artifact.sha256) != schema.sha256 {
            bail!(
                "security policy violation: release manifest cross-language schema {} has an incompatible digest",
                schema.path
            );
        }
        verify_bundled_artifact(&release_root, artifact, "cross-language schema")?;
    }

    let expected_runtime_paths = WEB_RUNTIME_ARTIFACT_PATHS
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let declared_runtime_paths = manifest
        .runtime_artifacts
        .iter()
        .map(|runtime| runtime.path.as_str())
        .collect::<BTreeSet<_>>();
    if declared_runtime_paths != expected_runtime_paths
        || manifest.runtime_artifacts.len() != WEB_RUNTIME_ARTIFACT_PATHS.len()
    {
        bail!(
            "security policy violation: release manifest Web runtime artifact closure is incomplete or unknown"
        );
    }
    let mut runtime_paths = BTreeSet::new();
    for runtime in &manifest.runtime_artifacts {
        if !runtime_paths.insert(runtime.path.as_str()) {
            bail!(
                "security policy violation: release manifest contains duplicate runtime artifact {}",
                runtime.path
            );
        }
        verify_bundled_artifact(&release_root, runtime, "runtime artifact")?;
    }
    let mut runtime_components = std::collections::BTreeMap::new();
    for component in &manifest.runtime_components {
        if runtime_components
            .insert(component.name.as_str(), component)
            .is_some()
        {
            bail!(
                "security policy violation: release manifest contains duplicate runtime component {}",
                component.name
            );
        }
        verify_bundled_runtime_component(&release_root, component)?;
    }

    let astro = runtime_components.get("astro-parser-wasm").context(
        "security policy violation: release manifest has no required Web runtime component astro-parser-wasm",
    )?;
    if astro.version != "4.0.0"
        || astro.kind != BundledRuntimeComponentKind::DataTree
        || astro.root != "libexec/astro"
        || astro.entrypoint.as_deref() != Some("libexec/astro/astro.wasm")
        || astro.license != "MIT"
    {
        bail!(
            "security policy violation: Astro parser runtime component does not match 4.0.0 at libexec/astro/astro.wasm"
        );
    }
    let typescript = runtime_components
        .get("typescript-native-compiler")
        .context(
            "security policy violation: release manifest has no required Web runtime component typescript-native-compiler",
        )?;
    let expected_typescript_entrypoint =
        format!("libexec/typescript/lib/{}", executable_name("tsc"));
    if typescript.version != "7.0.2"
        || typescript.kind != BundledRuntimeComponentKind::ExecutableTree
        || typescript.root != "libexec/typescript/lib"
        || typescript.entrypoint.as_deref() != Some(expected_typescript_entrypoint.as_str())
        || typescript.license != "Apache-2.0"
    {
        bail!(
            "security policy violation: TypeScript runtime component does not match 7.0.2 at {expected_typescript_entrypoint}"
        );
    }
    let rust_sysroot = runtime_components.get(RUST_SYSROOT_COMPONENT_NAME).context(
        "security policy violation: release manifest has no required Rust sysroot source component",
    )?;
    if rust_sysroot.version != RUST_SYSROOT_COMPONENT_VERSION
        || rust_sysroot.kind != BundledRuntimeComponentKind::DataTree
        || rust_sysroot.root != RUST_SYSROOT_COMPONENT_ROOT
        || rust_sysroot.entrypoint.is_some()
        || rust_sysroot.license != RUST_SYSROOT_LICENSE_EXPRESSION
    {
        bail!(
            "security policy violation: Rust sysroot source component does not match the pinned release compatibility unit"
        );
    }
    if manifest.runtime_requirements.get("web").map(String::as_str) != Some(WEB_RUNTIME_REQUIREMENT)
    {
        bail!(
            "security policy violation: release manifest Web runtime requirement must be {WEB_RUNTIME_REQUIREMENT}"
        );
    }

    let mut workers = std::collections::BTreeMap::new();
    for worker in &manifest.workers {
        if !matches!(worker.adapter.as_str(), "rust" | "go" | "web") {
            bail!(
                "security policy violation: release manifest contains unknown worker adapter {}",
                worker.adapter
            );
        }
        if workers.contains_key(worker.adapter.as_str()) {
            bail!(
                "security policy violation: release manifest contains duplicate {} workers",
                worker.adapter
            );
        }
        if worker.adapter != "rust" && worker.backend.is_some() {
            bail!(
                "security policy violation: {} worker cannot declare a Rust backend attestation",
                worker.adapter
            );
        }
        if worker.adapter == "web" {
            verify_web_worker_manifest(worker)?;
        } else if worker.semantic.is_some() {
            bail!(
                "security policy violation: {} worker cannot declare a Web semantic attestation",
                worker.adapter
            );
        }
        let expected_worker_path = if worker.adapter == "web" {
            "libexec/depgraph-web-worker.mjs".to_owned()
        } else {
            format!(
                "libexec/{}",
                executable_name(&format!("depgraph-{}-worker", worker.adapter))
            )
        };
        if worker.artifact.path != expected_worker_path {
            bail!(
                "security policy violation: {} worker path does not match {expected_worker_path}",
                worker.adapter
            );
        }
        if worker.version != env!("CARGO_PKG_VERSION") {
            bail!(
                "security policy violation: {} worker version {} does not match core version {}",
                worker.adapter,
                worker.version,
                env!("CARGO_PKG_VERSION")
            );
        }
        let artifact = verify_bundled_artifact(
            &release_root,
            &worker.artifact,
            &format!("{} worker", worker.adapter),
        )?;
        if worker.adapter != "web" && !is_executable_file(&artifact) {
            bail!(
                "security policy violation: bundled {} worker is not executable",
                worker.adapter
            );
        }
        workers.insert(worker.adapter.as_str(), (worker, artifact));
    }

    for required in ["rust", "go", "web"] {
        if !workers.contains_key(required) {
            bail!("security policy violation: release manifest has no {required} worker");
        }
    }
    verify_rust_worker_manifest(workers["rust"].0)?;

    let attested_rust_sysroot = release_root
        .join(&rust_sysroot.root)
        .canonicalize()
        .context("security policy violation: Rust sysroot component disappeared")?;
    let mut verified_specs = BTreeMap::new();
    for adapter in [AdapterKind::Rust, AdapterKind::Go, AdapterKind::Web] {
        let (entry, artifact) = workers.get(adapter.name()).with_context(|| {
            format!(
                "security policy violation: release manifest has no {} worker",
                adapter.name()
            )
        })?;
        let runtime_requirement =
            (adapter == AdapterKind::Web).then(|| WEB_RUNTIME_REQUIREMENT.to_owned());
        let mut spec = worker_spec_from_path(adapter, artifact.clone(), runtime_requirement);
        spec.expected_version = Some(entry.version.clone());
        spec.release_attested = matches!(adapter, AdapterKind::Rust | AdapterKind::Web);
        if adapter == AdapterKind::Rust {
            spec.attested_rust_sysroot = Some(attested_rust_sysroot.clone());
        }
        verified_specs.insert(adapter, spec);
    }
    Ok(verified_specs)
}

fn verified_release_root(manifest_path: &Path) -> Result<PathBuf> {
    let manifest_metadata = std::fs::symlink_metadata(manifest_path).with_context(|| {
        format!(
            "security policy violation: release manifest {} is missing",
            manifest_path.display()
        )
    })?;
    if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
        bail!(
            "security policy violation: release manifest {} must be a non-symlink regular file",
            manifest_path.display()
        );
    }
    let declared_root = manifest_path.parent().unwrap_or(Path::new("."));
    let root_metadata = std::fs::symlink_metadata(declared_root)
        .context("security policy violation: release root is missing")?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        bail!("security policy violation: release root must be a non-symlink directory");
    }
    declared_root
        .canonicalize()
        .context("security policy violation: failed to canonicalize release root")
}

fn verify_rust_worker_manifest(worker: &BundledWorker) -> Result<()> {
    if worker.version != env!("CARGO_PKG_VERSION") {
        bail!(
            "security policy violation: Rust worker version {} does not match core version {}",
            worker.version,
            env!("CARGO_PKG_VERSION")
        );
    }
    let backend = worker
        .backend
        .as_ref()
        .context("security policy violation: Rust worker has no backend attestation")?;
    if backend.kind != RUST_BACKEND_KIND
        || backend.version != RUST_BACKEND_VERSION
        || backend.revision != RUST_BACKEND_REVISION
        || backend.salsa_version != RUST_BACKEND_SALSA_VERSION
    {
        bail!(
            "security policy violation: Rust worker backend attestation does not match the core compatibility unit"
        );
    }
    Ok(())
}

fn verify_web_worker_manifest(worker: &BundledWorker) -> Result<()> {
    let semantic = worker
        .semantic
        .as_ref()
        .context("security policy violation: Web worker has no semantic compatibility unit")?;
    verify_web_semantic_compatibility(
        &semantic.typescript_version,
        &semantic.capabilities,
        &semantic.runtime_components,
        &semantic.runtime_artifacts,
    )
}

pub(crate) fn verify_web_semantic_compatibility(
    typescript_version: &str,
    capabilities: &[String],
    runtime_components: &[String],
    runtime_artifacts: &[String],
) -> Result<()> {
    let expected_capabilities = WEB_SEMANTIC_CAPABILITIES
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    let expected_components = WEB_SEMANTIC_RUNTIME_COMPONENTS
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    let expected_artifacts = WEB_SEMANTIC_RUNTIME_ARTIFACTS
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    if typescript_version != TYPESCRIPT_COMPILER_VERSION
        || capabilities != expected_capabilities
        || runtime_components != expected_components
        || runtime_artifacts != expected_artifacts
    {
        bail!(
            "security policy violation: Web worker semantic attestation does not match the core compatibility unit"
        );
    }
    Ok(())
}

fn verify_node_version(requirement: &str, version: &str) -> Result<()> {
    let minimum = requirement
        .strip_prefix("Node.js >=")
        .with_context(|| format!("unsupported web runtime requirement {requirement:?}"))?;
    let minimum = parse_version_triplet(minimum)
        .with_context(|| format!("invalid web runtime requirement {requirement:?}"))?;
    let actual = parse_version_triplet(version.trim().trim_start_matches('v'))
        .with_context(|| format!("unrecognized Node.js version {version:?}"))?;
    if actual < minimum {
        bail!(
            "Node.js runtime {}.{}.{} does not satisfy {requirement}",
            actual.0,
            actual.1,
            actual.2
        );
    }
    Ok(())
}

/// The Node.js runtime a scan of a repository would hand to the Web worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRuntimePreflight {
    pub node: PathBuf,
    pub version: String,
}

/// Checks the Web worker's Node.js requirement before any analysis starts, so
/// a long-running workflow can fail immediately instead of after the Rust and
/// Go workers. Returns `Ok(None)` when the repository has no `package.json`:
/// the scan then never starts the Web worker and needs no Node.js at all.
///
/// The runtime is resolved and probed the way the worker launch does it (the
/// sanitized PATH, a cleared environment, and a neutral working directory),
/// so version-manager shims select the same Node.js the scan would get.
pub fn preflight_web_runtime(root: &Path) -> Result<Option<WebRuntimePreflight>> {
    let config = crate::Config::load(root)?;
    let adapters = with_inventory_filter(&config, || detect_adapters(root, false))?;
    if !adapters.contains(&RepositoryAdapter::Scheduled(AdapterKind::Web)) {
        return Ok(None);
    }
    let node = resolve_safe_executable("node", root).map_err(|_| {
        anyhow::anyhow!(
            "TypeScript/JavaScript analysis of this repository (it contains package.json) needs {WEB_RUNTIME_REQUIREMENT}, but no node executable was found on PATH outside the repository; install Node.js {major} or newer, put it on PATH, and rerun",
            major = web_runtime_minimum_major()
        )
    })?;
    preflight_node_runtime(&node, root).map(Some)
}

fn preflight_node_runtime(node: &Path, root: &Path) -> Result<WebRuntimePreflight> {
    let version = probe_node_version_blocking(node, root).with_context(|| {
        format!(
            "TypeScript/JavaScript analysis needs {WEB_RUNTIME_REQUIREMENT}, but `{} --version` failed",
            node.display()
        )
    })?;
    if let Err(error) = verify_node_version(WEB_RUNTIME_REQUIREMENT, &version) {
        bail!(
            "{error:#} (found {}, which reports {version}); TypeScript/JavaScript analysis of this repository needs it because the repository contains package.json; put Node.js {major} or newer first on PATH (for example `mise use node@{major}`, `nvm use {major}`, or `fnm use {major}`) and rerun",
            node.display(),
            major = web_runtime_minimum_major()
        );
    }
    Ok(WebRuntimePreflight {
        node: node.to_path_buf(),
        version,
    })
}

fn web_runtime_minimum_major() -> u64 {
    WEB_RUNTIME_REQUIREMENT
        .strip_prefix("Node.js >=")
        .and_then(parse_version_triplet)
        .map_or(0, |(major, _, _)| major)
}

/// Synchronous counterpart of the async runtime probe, for callers that are
/// not inside a Tokio task context and must not start a runtime of their own.
fn probe_node_version_blocking(node: &Path, root: &Path) -> Result<String> {
    const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
    let neutral_cwd = neutral_working_directory(root)?;
    let mut command = Command::new(node);
    command
        .arg("--version")
        .current_dir(&neutral_cwd.path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    copy_safe_environment(&mut command, root)?;
    let mut child = command
        .as_std_mut()
        .spawn()
        .with_context(|| format!("failed to start {}", node.display()))?;
    let started = std::time::Instant::now();
    let mut poll_ms = 1_u64;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .context("failed to wait for node --version")?
        {
            break status;
        }
        let elapsed = started.elapsed();
        if elapsed > PROBE_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!("node --version timed out after 5 seconds");
        }
        let sleep_for = Duration::from_millis(poll_ms).min(PROBE_TIMEOUT.saturating_sub(elapsed));
        std::thread::sleep(sleep_for);
        poll_ms = match poll_ms {
            1 => 2,
            2 => 5,
            _ => 10,
        };
    };
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        use std::io::Read as _;
        pipe.by_ref()
            .take(64 * 1024)
            .read_to_end(&mut stdout)
            .context("failed to read node --version output")?;
    }
    if !status.success() {
        bail!("node --version exited with {status}");
    }
    let version = String::from_utf8(stdout).context("node --version returned non-UTF-8 output")?;
    Ok(version.trim().to_owned())
}

fn parse_version_triplet(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.split('-').next()?.parse().ok()?;
    Some((major, minor, patch))
}

pub(crate) fn verify_rust_release_handshake(
    handshake: &str,
    expected_adapter_version: &str,
    expected_backend_kind: &str,
    expected_backend_version: &str,
    expected_backend_revision: &str,
    expected_salsa_version: &str,
) -> Result<()> {
    let (identity, details) = handshake
        .split_once(" (protocol ")
        .context("security policy violation: malformed Rust worker handshake")?;
    let details = details
        .strip_suffix(')')
        .context("security policy violation: malformed Rust worker handshake")?;
    let mut identity = identity.split_whitespace();
    let name = identity.next().unwrap_or_default();
    let adapter_version = identity.next().unwrap_or_default();
    if identity.next().is_some()
        || name != "depgraph-rust-worker"
        || adapter_version != expected_adapter_version
    {
        bail!("security policy violation: Rust worker adapter handshake mismatch");
    }

    let mut fields = details.split("; ");
    let protocol = fields.next().unwrap_or_default();
    let backend_version = fields
        .next()
        .and_then(|field| field.strip_prefix("rust-analyzer "))
        .unwrap_or_default();
    let backend_revision = fields
        .next()
        .and_then(|field| field.strip_prefix("rust-analyzer-revision "))
        .unwrap_or_default();
    let salsa_version = fields
        .next()
        .and_then(|field| field.strip_prefix("salsa "))
        .unwrap_or_default();
    if fields.next().is_some()
        || protocol != "1.0"
        || expected_backend_kind != RUST_BACKEND_KIND
        || backend_version != expected_backend_version
        || backend_revision != expected_backend_revision
        || salsa_version != expected_salsa_version
    {
        bail!("security policy violation: Rust worker backend handshake mismatch");
    }
    Ok(())
}

pub(crate) fn verify_web_release_handshake(
    handshake: &str,
    expected_adapter_version: &str,
    expected_typescript_version: &str,
    expected_capabilities: &[String],
) -> Result<()> {
    let (identity, details) = handshake
        .split_once(" (protocol ")
        .context("security policy violation: malformed Web worker handshake")?;
    let details = details
        .strip_suffix(')')
        .context("security policy violation: malformed Web worker handshake")?;
    let mut identity = identity.split_whitespace();
    let name = identity.next().unwrap_or_default();
    let adapter_version = identity.next().unwrap_or_default();
    if identity.next().is_some()
        || name != "depgraph-web-worker"
        || adapter_version != expected_adapter_version
    {
        bail!("security policy violation: Web worker adapter handshake mismatch");
    }

    let mut fields = details.split("; ");
    let protocol = fields.next().unwrap_or_default();
    let typescript_version = fields
        .next()
        .and_then(|field| field.strip_prefix("typescript "))
        .unwrap_or_default();
    let capabilities = fields
        .next()
        .and_then(|field| field.strip_prefix("capabilities "))
        .map(|value| value.split(',').map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_default();
    if fields.next().is_some()
        || protocol != "1.0"
        || typescript_version != expected_typescript_version
        || capabilities != expected_capabilities
    {
        bail!("security policy violation: Web worker semantic handshake mismatch");
    }
    Ok(())
}

/// Release-relative paths of the companion executables that may locate
/// workers from the same verified release as the core.
const RELEASE_MCP_SERVER_BASENAME: &str = "depgraph-mcp";
const RELEASE_OPERATION_RUNNER_BASENAME: &str = "depgraph-operation-runner";

/// Accepts the running executable when it is the verified core or one of the
/// release companions the manifest attests by path and checksum.
///
/// `depgraph doctor` and `depgraph scan` run in the core, but the MCP server
/// answers `doctor_get` in its own process and MCP-submitted scans run in the
/// operation runner. Requiring the core path alone made both report every
/// worker as unavailable although the core's own scan used the same workers
/// (#569). A companion is accepted only at its fixed release path and only
/// after its checksum matches the manifest, so a binary copied next to a
/// release still fails closed.
fn verify_running_release_executable(
    release_root: &Path,
    manifest: &BundledManifest,
    core: &Path,
    running: &Path,
) -> Result<()> {
    let running = running
        .canonicalize()
        .context("security policy violation: failed to canonicalize the running executable")?;
    if running == core {
        return Ok(());
    }
    let companions = [
        (
            manifest.mcp_server.as_ref(),
            format!("bin/{}", executable_name(RELEASE_MCP_SERVER_BASENAME)),
            "MCP server executable",
        ),
        (
            manifest.operation_runner.as_ref(),
            format!(
                "libexec/{}",
                executable_name(RELEASE_OPERATION_RUNNER_BASENAME)
            ),
            "operation runner executable",
        ),
    ];
    for (artifact, expected_path, description) in companions {
        let Some(artifact) = artifact else {
            continue;
        };
        if artifact.path != expected_path
            || release_root.join(&artifact.path).canonicalize().ok() != Some(running.clone())
        {
            continue;
        }
        verify_bundled_artifact(release_root, artifact, description)?;
        return Ok(());
    }
    bail!(
        "security policy violation: the running executable is neither the release manifest core nor an attested release companion"
    )
}

fn verify_bundled_artifact(
    release_root: &Path,
    entry: &BundledArtifact,
    description: &str,
) -> Result<PathBuf> {
    reject_symlinked_component_path(release_root, &entry.path)?;
    let artifact = release_root
        .join(&entry.path)
        .canonicalize()
        .with_context(|| {
            format!(
                "security policy violation: bundled {description} {} is missing",
                entry.path
            )
        })?;
    if !artifact.starts_with(release_root) {
        bail!("security policy violation: bundled {description} path escapes the release root");
    }
    if !artifact.is_file() {
        bail!("security policy violation: bundled {description} is not a regular file");
    }
    let mut file = std::fs::File::open(&artifact).with_context(|| {
        format!("security policy violation: failed to read bundled {description}")
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).with_context(|| {
            format!("security policy violation: failed to read bundled {description}")
        })?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != entry.sha256 {
        bail!("security policy violation: bundled {description} checksum mismatch");
    }
    Ok(artifact)
}

pub(crate) fn verify_release_artifact(
    release_root: &Path,
    path: &str,
    sha256: &str,
    description: &str,
) -> Result<PathBuf> {
    let release_root = release_root
        .canonicalize()
        .context("security policy violation: failed to canonicalize release root")?;
    verify_bundled_artifact(
        &release_root,
        &BundledArtifact {
            path: path.to_owned(),
            sha256: sha256.to_owned(),
        },
        description,
    )
}

fn runtime_tree_digest(root: &Path) -> Result<String> {
    let mut entries = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).min_depth(1) {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            bail!(
                "security policy violation: symlink in bundled runtime component {}",
                entry.path().display()
            );
        }
        if entry.file_type().is_file() {
            let relative = entry
                .path()
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            entries.push((relative, true, entry.path().to_path_buf()));
        } else if entry.file_type().is_dir() {
            let relative = entry
                .path()
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            entries.push((relative, false, entry.path().to_path_buf()));
        } else {
            bail!(
                "security policy violation: unsupported entry in bundled runtime component {}",
                entry.path().display()
            );
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    if !entries.iter().any(|(_, is_file, _)| *is_file) {
        bail!("security policy violation: bundled runtime component is empty");
    }
    let mut digest = Sha256::new();
    digest.update(b"depgraph-runtime-tree-v2\0");
    let mut content = Vec::new();
    for (relative, is_file, path) in entries {
        digest.update([if is_file { b'f' } else { b'd' }]);
        let relative = relative.as_bytes();
        digest.update((relative.len() as u64).to_be_bytes());
        digest.update(relative);
        if is_file {
            content.clear();
            std::fs::File::open(&path)?.read_to_end(&mut content)?;
            digest.update((content.len() as u64).to_be_bytes());
            digest.update(&content);
        } else {
            digest.update(0_u64.to_be_bytes());
        }
    }
    Ok(hex::encode(digest.finalize()))
}

fn verify_bundled_runtime_component(
    release_root: &Path,
    component: &BundledRuntimeComponent,
) -> Result<PathBuf> {
    if component.name.trim().is_empty()
        || component.version.trim().is_empty()
        || component.license.trim().is_empty()
    {
        bail!(
            "security policy violation: bundled runtime component name, version, and license must be non-empty"
        );
    }
    if component.root.trim().is_empty() {
        bail!("security policy violation: bundled runtime component root must be non-empty");
    }
    if component
        .entrypoint
        .as_deref()
        .is_some_and(|entrypoint| entrypoint.trim().is_empty())
    {
        bail!(
            "security policy violation: bundled runtime component entrypoint must be non-empty when present"
        );
    }
    let release_root = release_root
        .canonicalize()
        .context("failed to canonicalize release root for runtime component")?;
    reject_symlinked_component_path(&release_root, &component.root)?;
    if let Some(entrypoint) = &component.entrypoint {
        reject_symlinked_component_path(&release_root, entrypoint)?;
    }
    let declared_root = release_root.join(&component.root);
    if std::fs::symlink_metadata(&declared_root)
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        bail!(
            "security policy violation: bundled runtime component root {} is a symlink",
            component.root
        );
    }
    let root = declared_root.canonicalize().with_context(|| {
        format!(
            "security policy violation: bundled runtime component {} is missing",
            component.name
        )
    })?;
    if !root.starts_with(&release_root) || !root.is_dir() {
        bail!(
            "security policy violation: bundled runtime component {} escapes the release root",
            component.name
        );
    }
    let entrypoint = component
        .entrypoint
        .as_deref()
        .map(|declared| {
            let entrypoint = release_root.join(declared).canonicalize().with_context(|| {
                format!(
                    "security policy violation: bundled runtime component entrypoint {declared} is missing"
                )
            })?;
            if !entrypoint.starts_with(&root) || !entrypoint.is_file() {
                bail!(
                    "security policy violation: bundled runtime component entrypoint {declared} escapes its root"
                );
            }
            Ok(entrypoint)
        })
        .transpose()?;
    match component.kind {
        BundledRuntimeComponentKind::ExecutableTree => {
            let entrypoint = entrypoint.as_deref().context(
                "security policy violation: executable-tree runtime component has no entrypoint",
            )?;
            if !is_executable_file(entrypoint) {
                bail!(
                    "security policy violation: executable-tree runtime component entrypoint is not executable"
                );
            }
        }
        BundledRuntimeComponentKind::DataTree => {}
    }
    if runtime_tree_digest(&root)? != component.sha256 {
        bail!(
            "security policy violation: bundled runtime component {} checksum mismatch",
            component.name
        );
    }
    Ok(entrypoint.unwrap_or(root))
}

fn reject_symlinked_component_path(release_root: &Path, declared: &str) -> Result<()> {
    let declared = Path::new(declared);
    if declared.is_absolute()
        || declared
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!(
            "security policy violation: invalid bundled runtime component path {}",
            declared.display()
        );
    }
    let mut current = release_root.to_path_buf();
    for component in declared.components() {
        let std::path::Component::Normal(component) = component else {
            unreachable!();
        };
        current.push(component);
        if std::fs::symlink_metadata(&current)
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            bail!(
                "security policy violation: symlink in bundled runtime component path {}",
                current.display()
            );
        }
    }
    Ok(())
}

pub(crate) struct ReleaseRuntimeComponentAttestation<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) root: &'a str,
    pub(crate) entrypoint: Option<&'a str>,
    pub(crate) license: &'a str,
    pub(crate) sha256: &'a str,
}

pub(crate) fn verify_release_runtime_component(
    release_root: &Path,
    component: &ReleaseRuntimeComponentAttestation<'_>,
) -> Result<()> {
    verify_bundled_runtime_component(
        release_root,
        &BundledRuntimeComponent {
            name: component.name.to_owned(),
            version: component.version.to_owned(),
            kind: BundledRuntimeComponentKind::parse(component.kind)?,
            root: component.root.to_owned(),
            entrypoint: component.entrypoint.map(ToOwned::to_owned),
            license: component.license.to_owned(),
            sha256: component.sha256.to_owned(),
        },
    )?;
    Ok(())
}

fn worker_spec_from_path(
    adapter: AdapterKind,
    path: PathBuf,
    runtime_requirement: Option<String>,
) -> WorkerSpec {
    if adapter == AdapterKind::Web {
        let entrypoint = process_argument_path(&path);
        WorkerSpec {
            adapter,
            program: OsString::from("node"),
            leading_args: vec![entrypoint.clone()],
            display: format!("node {}", Path::new(&entrypoint).display()),
            artifact_path: path,
            runtime_requirement,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        }
    } else {
        WorkerSpec {
            adapter,
            program: path.clone().into_os_string(),
            leading_args: Vec::new(),
            display: path.display().to_string(),
            artifact_path: path,
            runtime_requirement,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        }
    }
}

// Windows canonicalization deliberately returns a verbatim path (`\\?\...`).
// That form is useful for integrity and confinement checks, but Node.js treats
// a verbatim drive path passed as its entry script as `C:` and fails with
// EISDIR. Preserve the canonical artifact path on WorkerSpec and normalize
// only the argument handed to the external runtime.
#[cfg(windows)]
pub(crate) fn process_argument_path(path: &Path) -> OsString {
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    OsString::from_wide(&without_windows_verbatim_prefix(&wide))
}

#[cfg(not(windows))]
pub(crate) fn process_argument_path(path: &Path) -> OsString {
    path.as_os_str().to_owned()
}

#[cfg(any(windows, test))]
fn without_windows_verbatim_prefix(path: &[u16]) -> Vec<u16> {
    const VERBATIM: &[u16] = &[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const VERBATIM_UNC: &[u16] = &[
        b'\\' as u16,
        b'\\' as u16,
        b'?' as u16,
        b'\\' as u16,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        b'\\' as u16,
    ];

    if let Some(rest) = path.strip_prefix(VERBATIM_UNC) {
        [b'\\' as u16, b'\\' as u16]
            .into_iter()
            .chain(rest.iter().copied())
            .collect()
    } else if let Some(rest) = path.strip_prefix(VERBATIM) {
        rest.to_vec()
    } else {
        path.to_vec()
    }
}

#[cfg(windows)]
fn executable_name(name: &str) -> String {
    format!("{name}.exe")
}

#[cfg(not(windows))]
fn executable_name(name: &str) -> String {
    name.to_owned()
}

pub async fn execute_worker(
    spec: WorkerSpec,
    root: PathBuf,
    scan_id: String,
    config: ScanConfig,
    profiles: ProfileConfig,
) -> WorkerOutput {
    let adapter = spec.adapter;
    let result = execute_worker_inner(&spec, &root, &scan_id, &config, &profiles).await;
    worker_output(adapter, result)
}

fn worker_output<A>(adapter: A, result: Result<WorkerExecution>) -> WorkerOutput<A> {
    match result {
        Ok(execution) => WorkerOutput {
            adapter,
            events: execution.events,
            stderr: execution.stderr,
            stderr_truncated: execution.stderr_truncated,
            error: execution.error,
            failure_kind: execution.failure_kind,
            security_violation: execution.security_violation,
            peak_memory_bytes: execution.peak_memory_bytes,
        },
        Err(error) => {
            let error = format!("{error:#}");
            WorkerOutput {
                adapter,
                events: WorkerEvents::default(),
                stderr: error.clone(),
                stderr_truncated: false,
                failure_kind: Some(WorkerFailureKind::Launch),
                security_violation: is_security_error(&error),
                error: Some(error),
                peak_memory_bytes: None,
            }
        }
    }
}

pub(crate) async fn execute_python_worker(
    spec: &WorkerSpec<RepositoryAdapter>,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    profiles: &ProfileConfig,
    paths: &[String],
    cancellation: &CancellationToken,
) -> WorkerOutput<RepositoryAdapter> {
    let result = async {
        // 検出とキャッシュが参照した一覧から抽出し、実行時の再列挙を防ぐ。
        let inventory = crate::repository_inventory::RepositoryFileInventory {
            contract_version: crate::repository_inventory::REPOSITORY_INVENTORY_CONTRACT_VERSION
                .into(),
            paths: paths
                .iter()
                .filter(|path| is_python_input(path))
                .cloned()
                .collect(),
        };
        let mut file = tempfile::Builder::new()
            .prefix("depgraph-python-inventory-")
            .tempfile()?;
        let mut writer = BufWriter::new(file.as_file_mut());
        serde_json::to_writer(&mut writer, &inventory)?;
        writer.flush()?;
        drop(writer);
        execute_worker_inner_with_request(
            spec,
            root,
            scan_id,
            config,
            profiles,
            WorkerRequestFiles {
                inventory: Some(file.path()),
                ..WorkerRequestFiles::default()
            },
            async {
                cancellation.cancelled().await;
                Ok(())
            },
        )
        .await
    }
    .await;
    worker_output(spec.adapter, result)
}

pub(crate) struct WorkerUnitInput {
    pub root: PathBuf,
    pub scan_id: String,
    pub config: ScanConfig,
    pub profiles: ProfileConfig,
    pub cancellation: CancellationToken,
    pub inventory: PathBuf,
    /// Names the unit to a worker that does not analyze the whole repository.
    pub unit_request: Option<PathBuf>,
    /// Whether the worker may run more units after this one.
    pub more_units: bool,
    /// Scan-scoped cache directory that units of this adapter share, and the
    /// environment variable that names it to the worker.  The Go worker admits
    /// it only when it lies outside the scan root.
    pub scan_cache: Option<(&'static str, PathBuf)>,
    /// Scan-scoped cache of verified runtime `--version` probes (e.g. `node --version`).
    pub runtime_versions: Option<Arc<RuntimeVersionCache>>,
    /// Where to announce the events of a large stream before it ends.
    pub large_streams: Option<LargeStreams>,
}

/// What one run of a unit came to.
struct UnitRun {
    output: WorkerOutput,
    exceeded_output_limit: bool,
    kept_worker: Option<KeptWorker>,
}

/// Runs one unit, in `kept_worker` if there is one. Returns the worker too when
/// it waits for another unit. `check` tells whether the output of a run is what
/// was asked for.
pub(crate) async fn execute_worker_unit(
    spec: &WorkerSpec,
    input: WorkerUnitInput,
    kept_worker: Option<KeptWorker>,
    check: impl Fn(&WorkerOutput) -> Result<()>,
) -> (WorkerOutput, Option<KeptWorker>) {
    // Each run is checked, so that no other run hides a violation.
    let run_in = async |kept_worker| {
        let mut run = execute_worker_unit_in(spec, &input, kept_worker).await;
        if let Err(error) = check(&run.output) {
            run.output.error = Some(format!("security policy violation: {error}"));
            run.output.failure_kind = Some(WorkerFailureKind::MalformedProtocol);
            run.output.security_violation = true;
            run.output.events.clear();
        }
        run
    };
    if let Some(worker) = kept_worker {
        let UnitRun {
            mut output,
            exceeded_output_limit,
            kept_worker,
        } = run_in(Some(worker)).await;
        if exceeded_output_limit && output.failure_kind == Some(WorkerFailureKind::NonzeroExit) {
            // It is this that a smaller unit can avoid.
            output.failure_kind = Some(WorkerFailureKind::OutputLimit);
        }
        let is_final = output.error.is_none()
            || output.security_violation
            || exceeded_output_limit
            || output.failure_kind == Some(WorkerFailureKind::Cancelled);
        if is_final {
            return (output, kept_worker);
        }
        // Whatever the earlier units left behind may be the cause.
        tracing::warn!(
            worker = spec.display,
            error = output.error,
            "a worker failed after it finished other units; the unit runs again in a new worker"
        );
    }
    let run = run_in(None).await;
    (run.output, run.kept_worker)
}

async fn execute_worker_unit_in(
    spec: &WorkerSpec,
    input: &WorkerUnitInput,
    kept_worker: Option<KeptWorker>,
) -> UnitRun {
    let WorkerUnitInput {
        root,
        scan_id,
        config,
        profiles,
        ..
    } = input;
    let files = WorkerRequestFiles {
        delta_request: None,
        inventory: Some(&input.inventory),
        unit_request: input.unit_request.as_deref(),
        more_units: input.more_units,
        scan_cache: input.scan_cache.as_ref(),
        runtime_versions: input.runtime_versions.as_deref(),
        large_streams: input.large_streams.as_ref(),
    };
    let mut cancellation = std::pin::pin!(async {
        input.cancellation.cancelled().await;
        Ok(())
    });
    let process = match kept_worker {
        Some(worker) => worker.for_unit(files.unit_request, &input.inventory),
        None => {
            let cancellation = cancellation.as_mut();
            launch_worker(spec, root, scan_id, config, profiles, &files, cancellation).await
        }
    };
    let mut result = match process {
        Ok(process) => {
            run_in_worker(process, spec, root, scan_id, config, &files, cancellation).await
        }
        Err(error) => Err(error),
    };
    let kept_worker = (result.as_mut().ok()).and_then(|execution| execution.kept_worker.take());
    UnitRun {
        exceeded_output_limit: result.as_ref().is_ok_and(|it| it.exceeded_output_limit),
        output: worker_output(spec.adapter, result),
        kept_worker,
    }
}

pub(crate) async fn execute_worker_delta_with_cancellation(
    spec: WorkerSpec,
    root: PathBuf,
    config: ScanConfig,
    profiles: ProfileConfig,
    request: WorkerDeltaRequest,
    cancellation: CancellationToken,
) -> WorkerDeltaOutput {
    let adapter = spec.adapter;
    let scan_id = request.scan_id.clone();
    match execute_worker_inner_with_cancellation(
        &spec,
        &root,
        &scan_id,
        &config,
        &profiles,
        Some(&request),
        async move {
            cancellation.cancelled().await;
            Ok(())
        },
    )
    .await
    {
        Ok(execution) => WorkerDeltaOutput {
            adapter,
            delta: execution.delta,
            stderr: execution.stderr,
            stderr_truncated: execution.stderr_truncated,
            error: execution.error,
            failure_kind: execution.failure_kind,
            security_violation: execution.security_violation,
        },
        Err(error) => {
            let error = format!("{error:#}");
            WorkerDeltaOutput {
                adapter,
                delta: None,
                stderr: error.clone(),
                stderr_truncated: false,
                failure_kind: Some(WorkerFailureKind::Launch),
                security_violation: is_security_error(&error),
                error: Some(error),
            }
        }
    }
}

pub(crate) fn is_security_error(error: &str) -> bool {
    error.starts_with("security policy violation:")
        || error.starts_with("security policy violation at line ")
        || error.starts_with("safe-mode scan reports project_code_executed=true")
        || (error.starts_with("protocol path ") && error.contains(" escapes scan root "))
        || (error.starts_with("bundled ") && error.contains(" checksum mismatch"))
}

async fn execute_worker_inner(
    spec: &WorkerSpec,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    profiles: &ProfileConfig,
) -> Result<WorkerExecution> {
    execute_worker_inner_with_cancellation(
        spec,
        root,
        scan_id,
        config,
        profiles,
        None,
        tokio::signal::ctrl_c(),
    )
    .await
}

async fn execute_worker_inner_with_cancellation<F>(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    profiles: &ProfileConfig,
    delta_request: Option<&WorkerDeltaRequest>,
    cancellation: F,
) -> Result<WorkerExecution>
where
    F: Future<Output = std::io::Result<()>>,
{
    execute_worker_inner_with_request(
        spec,
        root,
        scan_id,
        config,
        profiles,
        WorkerRequestFiles {
            delta_request,
            ..WorkerRequestFiles::default()
        },
        cancellation,
    )
    .await
}

#[derive(Default)]
struct WorkerRequestFiles<'a> {
    delta_request: Option<&'a WorkerDeltaRequest>,
    inventory: Option<&'a Path>,
    unit_request: Option<&'a Path>,
    more_units: bool,
    scan_cache: Option<&'a (&'static str, PathBuf)>,
    runtime_versions: Option<&'a RuntimeVersionCache>,
    large_streams: Option<&'a LargeStreams>,
}

/// Starts a worker on its first unit.
async fn launch_worker<F>(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    profiles: &ProfileConfig,
    input: &WorkerRequestFiles<'_>,
    cancellation: Pin<&mut F>,
) -> Result<WorkerProcess>
where
    F: Future<Output = std::io::Result<()>>,
{
    let adapter = spec.adapter.into();
    let delta_request = input.delta_request;
    let program = resolve_worker_program(spec, root)?;
    if let Some(requirement) = &spec.runtime_requirement {
        let program_path = Path::new(&program);
        if let Some(cached) = input
            .runtime_versions
            .and_then(|cache| cache.get(program_path))
        {
            verify_node_version(requirement, &cached)?;
        } else {
            let before = input
                .runtime_versions
                .and_then(|cache| cache.trusted_stamp(program_path));
            let output =
                run_probe_with_signal(&program, &[OsString::from("--version")], root, cancellation)
                    .await?;
            if !output.status.success() {
                bail!("Node.js runtime version check failed");
            }
            let version = String::from_utf8(output.stdout)
                .context("Node.js runtime returned a non-UTF-8 version")?;
            verify_node_version(requirement, &version)?;
            if let Some(cache) = input.runtime_versions {
                cache.remember_if_unchanged(program_path, before, &version);
            }
        }
    }

    let working_directory = neutral_working_directory(root)?;
    let generated_inventory = if input.inventory.is_none() {
        Some(
            if adapter == RepositoryAdapter::Scheduled(AdapterKind::Go) {
                write_worker_inventory_file(root, &config.exclude)?
            } else {
                write_repository_inventory_file(root)?
            },
        )
    } else {
        None
    };
    let mut delta_request_file = None;
    if let Some(request) = delta_request {
        request.validate().context("invalid worker delta request")?;
        let mut file = tempfile::Builder::new()
            .prefix("depgraph-worker-delta-")
            .tempfile()
            .context("failed to create worker delta request file")?;
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let request_parent = file
            .path()
            .parent()
            .context("worker delta request file has no parent")?
            .canonicalize()
            .context("failed to canonicalize worker delta request directory")?;
        if request_parent.starts_with(&canonical_root) {
            bail!("security policy violation: worker delta request file is inside the scan root");
        }
        {
            let mut writer = BufWriter::new(file.as_file_mut());
            serde_json::to_writer(&mut writer, request)
                .context("failed to serialize worker delta request")?;
            writer
                .flush()
                .context("failed to flush worker delta request")?;
        }
        delta_request_file = Some(file);
    }
    let mut command = Command::new(&program);
    command.args(&spec.leading_args);
    if let Some(unit) = input.unit_request {
        command.arg("--analysis-unit").arg(unit);
    }
    command
        .arg("--root")
        .arg(root)
        .arg("--scan-id")
        .arg(scan_id)
        .current_dir(&working_directory.path)
        .stdin(if input.more_units {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();
    let repository_inventory_path = input
        .inventory
        .or_else(|| generated_inventory.as_ref().map(|file| file.path()))
        .context("worker repository inventory is unavailable")?;
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let inventory_parent = repository_inventory_path
        .parent()
        .context("repository inventory file has no parent")?
        .canonicalize()
        .context("failed to canonicalize repository inventory directory")?;
    if inventory_parent.starts_with(&canonical_root) {
        bail!("security policy violation: repository inventory file is inside the scan root");
    }
    command
        .arg("--inventory-file")
        .arg(repository_inventory_path);
    if adapter == RepositoryAdapter::Python {
        command.env("PYTHONDONTWRITEBYTECODE", "1");
    } else {
        copy_safe_environment(&mut command, root)?;
        command
            .env("DEPGRAPH_SAFE_MODE", "1")
            .env(
                "DEPGRAPH_PROFILE_CONFIG",
                serde_json::to_string(profiles)
                    .context("serialize worker profile configuration")?,
            )
            .env("GOPROXY", "off")
            .env("GOSUMDB", "off")
            .env("GOTOOLCHAIN", "local")
            .env("GOPACKAGESDRIVER", "off")
            .env("GOFLAGS", "-mod=readonly")
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS", "cargo:token");
    }
    if let Some(file) = delta_request_file.as_ref() {
        command.arg("--delta-request").arg(file.path());
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.as_std_mut().process_group(0);
    }
    if adapter == AdapterKind::Go {
        // Go's soft runtime limit excludes some resident memory, and go list
        // children share the worker's hard process-tree RSS budget. Reserve
        // headroom so GC starts before the 250ms RSS watch reaches that budget.
        let go_memory_limit = config.max_worker_memory_bytes - config.max_worker_memory_bytes / 4;
        command.env("GOMEMLIMIT", go_memory_limit.to_string());
        command.env(
            "DEPGRAPH_GO_LOAD_TIMEOUT_SECONDS",
            config.worker_timeout_seconds.to_string(),
        );
    }
    if delta_request.is_none() && requests_compact_evidence(adapter.name()) {
        command.env(COMPACT_EVIDENCE_REQUEST_ENV, COMPACT_EVIDENCE_ENCODING_V1);
    }
    if adapter == AdapterKind::Rust && std::env::var("DEPGRAPH_SCAN_PROFILE").as_deref() == Ok("1")
    {
        command.env("DEPGRAPH_SCAN_PROFILE", "1");
    }
    if input.more_units {
        command.env(UNIT_REQUESTS_ENV, UNIT_REQUESTS_ON_STDIN);
    }
    if let Some((name, directory)) = input.scan_cache {
        command.env(name, directory);
    }
    if adapter == AdapterKind::Rust && spec.release_attested {
        let sysroot = spec.attested_rust_sysroot.as_ref().context(
            "security policy violation: verified Rust worker has no attested sysroot component",
        )?;
        command
            .env(RUST_RELEASE_GATE_ENV, RUST_RELEASE_GATE_VERIFIED)
            .env(RUST_SYSROOT_ROOT_ENV, sysroot);
    }
    if adapter == AdapterKind::Web && spec.release_attested {
        command.env(
            TYPESCRIPT_RELEASE_GATE_ENV,
            TYPESCRIPT_RELEASE_GATE_VERIFIED,
        );
    }

    let mut child = command
        .spawn()
        .with_context(|| format!("failed to start {}", spec.display))?;
    let guard = ProcessTreeGuard::attach(&child)
        .with_context(|| format!("failed to isolate {} process tree", spec.display))?;
    let stdout = child
        .stdout
        .take()
        .context("worker stdout pipe is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("worker stderr pipe is unavailable")?;
    let requests = child.stdin.take();
    let request_files = [generated_inventory, delta_request_file];
    Ok(WorkerProcess {
        child,
        guard,
        requests,
        next_request: Vec::new(),
        stdout,
        stderr,
        _working_directory: working_directory,
        _request_files: request_files.into_iter().flatten().collect(),
    })
}

/// How a unit ended.
enum UnitEnd {
    Exited(std::io::Result<std::process::ExitStatus>),
    /// The worker waits for the next unit.
    Finished(ChildStdout, ChildStderr),
    /// The worker did not take its request.
    NotAsked(std::io::Error),
}

async fn execute_worker_inner_with_request<F>(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    profiles: &ProfileConfig,
    input: WorkerRequestFiles<'_>,
    cancellation: F,
) -> Result<WorkerExecution>
where
    F: Future<Output = std::io::Result<()>>,
{
    tokio::pin!(cancellation);
    let process = launch_worker(
        spec,
        root,
        scan_id,
        config,
        profiles,
        &input,
        cancellation.as_mut(),
    )
    .await?;
    run_in_worker(process, spec, root, scan_id, config, &input, cancellation).await
}

/// Waits for the output of a worker that knows its unit, and checks it.
async fn run_in_worker<F>(
    mut process: WorkerProcess,
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    input: &WorkerRequestFiles<'_>,
    mut cancellation: Pin<&mut F>,
) -> Result<WorkerExecution>
where
    F: Future<Output = std::io::Result<()>>,
{
    let adapter = spec.adapter.into();
    let delta_request = input.delta_request;
    let more_units = process.requests.is_some();
    let (stdout, stdout_back) = UnitOutput::new(process.stdout, more_units);
    let (stderr, stderr_back) = UnitOutput::new(process.stderr, more_units);
    let (child, process_guard) = (&mut process.child, &process.guard);
    // Parsing and contract validation can process a large bounded stream.
    // Keep that synchronous work off the async executor so another worker's
    // pipe reader and deadline can still run while this output is validated.
    // It goes on while the worker writes.
    let validate = |large_streams| {
        protocol_validation(spec, root, scan_id, config, delta_request, large_streams)
    };
    let (blocks, received_blocks) = mpsc::channel();
    let time_limit = Duration::from_secs(config.worker_timeout_seconds);
    let (progress_sender, progress_receiver) = tokio::sync::watch::channel(0_u64);
    let observe_progress = input.inventory.is_some() && adapter != RepositoryAdapter::Python;
    let room = stream::WaitingRoom::new(time_limit / 10, progress_sender.clone());
    if !observe_progress {
        // Its time limit cannot take account of being held up.
        room.open();
    }
    let validation = run_protocol_validation({
        let validate = validate(input.large_streams.cloned());
        move || validate(received_blocks)
    });
    let stdout_task = tokio::spawn(stream::send_blocks(
        stdout,
        config.max_protocol_bytes,
        blocks,
        room.clone(),
    ));
    let request = std::mem::take(&mut process.next_request);
    let requests = process.requests.as_mut();
    let stderr_task = if observe_progress {
        tokio::spawn(crate::worker_progress::read_progress_stderr(
            stderr,
            config.max_stderr_bytes,
            progress_sender,
        ))
    } else {
        tokio::spawn(read_capped(stderr, config.max_stderr_bytes))
    };

    let mut errors = Vec::new();
    let mut failure_kinds = Vec::new();
    enum WaitResult {
        Unit(std::result::Result<UnitEnd, ()>),
        Cancelled(std::io::Result<()>),
        Memory(std::io::Result<u64>),
    }
    let wait_result = tokio::select! {
        result = async {
            let given_back = async {
                match tokio::join!(stdout_back, stderr_back) {
                    (Ok(stdout), Ok(stderr)) => UnitEnd::Finished(stdout, stderr),
                    // A stream that ended belongs to a process that ends.
                    _ => std::future::pending().await,
                }
            };
            let end = async {
                if let Err(error) = send_request(requests, &request).await {
                    return UnitEnd::NotAsked(error);
                }
                tokio::select! {
                    status = child.wait() => UnitEnd::Exited(status),
                    finished = given_back => finished,
                }
            };
            if observe_progress {
                crate::worker_progress::wait_with_progress(end, time_limit, progress_receiver).await
            } else {
                timeout(time_limit, end).await.map_err(|_| ())
            }
        } => {
            WaitResult::Unit(result)
        }
        signal = cancellation.as_mut() => WaitResult::Cancelled(signal),
        memory = process_guard.wait_for_memory_limit(config.max_worker_memory_bytes) => WaitResult::Memory(memory),
    };
    // The rest of the output is in the pipe.
    room.open();
    let mut finished = None;
    match wait_result {
        WaitResult::Unit(Ok(UnitEnd::Finished(stdout, stderr))) => {
            finished = Some((stdout, stderr));
        }
        WaitResult::Unit(Ok(UnitEnd::Exited(Ok(status)))) if !status.success() => {
            errors.push(format!("{} exited with {status}", spec.display));
            // Adapters use 124 when an internal operation exhausts its time
            // budget, so the scheduler can retry a smaller analysis unit.
            failure_kinds.push(if status.code() == Some(124) {
                WorkerFailureKind::Timeout
            } else if is_crash(status) {
                WorkerFailureKind::Crash
            } else {
                WorkerFailureKind::NonzeroExit
            });
        }
        WaitResult::Unit(Ok(UnitEnd::Exited(Ok(_)))) => {}
        WaitResult::Unit(Ok(UnitEnd::Exited(Err(error)))) => {
            errors.push(format!("failed to wait for {}: {error}", spec.display));
            failure_kinds.push(WorkerFailureKind::Other);
        }
        WaitResult::Unit(Ok(UnitEnd::NotAsked(error))) => {
            errors.push(format!(
                "{} did not take its next unit: {error}",
                spec.display
            ));
            failure_kinds.push(WorkerFailureKind::Other);
            terminate_worker(child, process_guard).await;
        }
        WaitResult::Unit(Err(())) => {
            errors.push(format!(
                "{} timed out after {} seconds",
                spec.display, config.worker_timeout_seconds
            ));
            failure_kinds.push(WorkerFailureKind::Timeout);
            terminate_worker(child, process_guard).await;
        }
        WaitResult::Cancelled(signal) => {
            if let Err(error) = signal {
                errors.push(format!("failed to listen for cancellation: {error}"));
                failure_kinds.push(WorkerFailureKind::Other);
            } else {
                errors.push(format!("{} cancelled by user", spec.display));
                failure_kinds.push(WorkerFailureKind::Cancelled);
            }
            terminate_worker(child, process_guard).await;
        }
        WaitResult::Memory(result) => {
            match result {
                Ok(bytes) => {
                    errors.push(format!(
                        "{} exceeded its worker memory budget: {bytes} bytes > {} bytes",
                        spec.display, config.max_worker_memory_bytes
                    ));
                    failure_kinds.push(WorkerFailureKind::MemoryLimit);
                }
                Err(error) => {
                    errors.push(format!(
                        "failed to account for {} worker memory: {error}",
                        spec.display
                    ));
                    failure_kinds.push(WorkerFailureKind::Other);
                }
            }
            terminate_worker(child, process_guard).await;
        }
    }
    let peak_memory_bytes = process_guard.peak_memory_bytes();
    let kept_worker = if let Some((stdout, stderr)) = finished {
        process.stdout = stdout;
        process.stderr = stderr;
        Some(KeptWorker::new(spec, process))
    } else {
        // A well-behaved worker has no live descendants after its direct
        // process exits. Closing the tree here also guarantees inherited pipes
        // reach EOF.
        process_guard.terminate();
        None
    };

    let previous_error_count = errors.len();
    let ((), stdout_truncated) = finish_reader(stdout_task, "stdout", &mut errors).await?;
    let stdout_abandoned = errors.len() > previous_error_count;
    failure_kinds.extend(std::iter::repeat_n(
        WorkerFailureKind::Other,
        errors.len() - previous_error_count,
    ));
    let previous_error_count = errors.len();
    let (stderr_bytes, stderr_truncated) =
        finish_reader(stderr_task, "stderr", &mut errors).await?;
    failure_kinds.extend(std::iter::repeat_n(
        WorkerFailureKind::Other,
        errors.len() - previous_error_count,
    ));
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let (parsed, delta) = if stdout_abandoned {
        // What arrived of the output does not count then.
        validate(None)(mpsc::channel().1)
    } else {
        validation.await?
    };
    let ParsedProtocol {
        events,
        error: parsed_error,
        failure_kind: parsed_failure_kind,
        security_violation: parsed_security_violation,
    } = parsed;
    if stdout_truncated {
        errors.push(format!(
            "{} protocol output exceeded {} bytes",
            spec.display, config.max_protocol_bytes
        ));
        failure_kinds.push(WorkerFailureKind::OutputLimit);
    }
    if let Some(error) = parsed_error {
        errors.push(error);
        failure_kinds
            .push(parsed_failure_kind.expect("a protocol error always has a typed failure kind"));
    }
    // Classify only supervisor/protocol errors. Worker stderr is retained for
    // diagnosis but must never be able to spoof timeout/security categories.
    let control_error = (!errors.is_empty()).then(|| errors.join("; "));
    let failure_kind = select_worker_failure_kind(&failure_kinds);
    let security_violation = parsed_security_violation;
    let error = match (control_error, stderr.is_empty()) {
        (Some(error), false) => Some(format!("{error}; stderr: {stderr}")),
        (error, _) => error,
    };
    Ok(WorkerExecution {
        events,
        delta,
        stderr,
        stderr_truncated,
        error,
        failure_kind,
        security_violation,
        peak_memory_bytes,
        // A stream that never ended counts as truncated, too.
        exceeded_output_limit: (stdout_truncated && !stdout_abandoned)
            || parsed_failure_kind == Some(WorkerFailureKind::OutputLimit),
        kept_worker,
    })
}

/// Starts `validation` on a thread that may block.
fn run_protocol_validation<F, T>(validation: F) -> impl Future<Output = Result<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let validation = tokio::task::spawn_blocking(validation);
    async {
        validation
            .await
            .context("worker protocol validation task failed")
    }
}

/// Parses and validates the output of a worker from its blocks of lines.
fn protocol_validation(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
    delta_request: Option<&WorkerDeltaRequest>,
    large_streams: Option<LargeStreams>,
) -> impl FnOnce(mpsc::Receiver<stream::LineBlock>) -> (ParsedProtocol, Option<ValidatedDelta>)
+ Send
+ 'static {
    let adapter = spec.adapter.into();
    let root = root.to_path_buf();
    let scan_id = scan_id.to_owned();
    let delta_request = delta_request.cloned();
    let max_line_bytes = config.max_protocol_line_bytes;
    let max_protocol_bytes = config.max_protocol_bytes;
    let expected_version = spec.expected_version.clone();
    let release_attested = spec.release_attested;
    move |blocks| {
        if let Some(request) = delta_request.as_ref() {
            let mut output = Vec::new();
            for block in blocks {
                output.extend_from_slice(block.as_ref());
            }
            let parsed = parse_delta_events(
                &output,
                request,
                max_line_bytes,
                expected_version.as_deref(),
            );
            let protocol = ParsedProtocol {
                events: WorkerEvents::default(),
                error: parsed.error,
                failure_kind: parsed.failure_kind,
                security_violation: parsed.security_violation,
            };
            return (protocol, parsed.delta);
        }
        // Restoring the compact evidence encoding may at most double
        // the bytes read, so a worker cannot amplify its bounded
        // output into unbounded core memory (#578).
        let parsed = parse_received_events(
            &blocks,
            &scan_id,
            adapter.name(),
            &root,
            max_line_bytes,
            expected_version.as_deref(),
            Some(release_attested),
            max_protocol_bytes,
            large_streams,
        );
        (parsed, None)
    }
}

pub(crate) async fn read_capped(
    mut reader: impl AsyncRead + Unpin,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut stored = Vec::with_capacity(limit.min(64 * 1024));
    let mut truncated = false;
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        let remaining = limit.saturating_sub(stored.len());
        let keep = remaining.min(read);
        stored.extend_from_slice(&buffer[..keep]);
        truncated |= keep < read;
    }
    Ok((stored, truncated))
}

pub(crate) async fn finish_reader<T: Default>(
    mut task: tokio::task::JoinHandle<std::io::Result<(T, bool)>>,
    stream: &str,
    errors: &mut Vec<String>,
) -> Result<(T, bool)> {
    match timeout(Duration::from_secs(2), &mut task).await {
        Ok(result) => result
            .context("worker output reader task failed")?
            .context("worker output read failed"),
        Err(_) => {
            task.abort();
            let _ = task.await;
            errors.push(format!(
                "worker {stream} remained open after process termination"
            ));
            Ok((T::default(), true))
        }
    }
}

pub(crate) async fn terminate_worker(child: &mut tokio::process::Child, guard: &ProcessTreeGuard) {
    guard.terminate();
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// The canonical form of an absolute path that exists outside of the root. No
/// other path of the environment is given to a tool.
pub(crate) fn path_outside_root(root: &Path, path: &Path) -> Option<PathBuf> {
    let canonical = path.is_absolute().then(|| path.canonicalize().ok())??;
    (!canonical.starts_with(root)).then_some(canonical)
}

pub(crate) fn copy_safe_environment(command: &mut Command, root: &Path) -> Result<()> {
    command.env("PATH", sanitized_path(root)?);
    const PATH_KEYS: &[&str] = &[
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
    ];
    for key in PATH_KEYS {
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

pub(crate) fn sanitized_path(root: &Path) -> Result<OsString> {
    let raw = std::env::var_os("PATH")
        .context("security policy violation: PATH is unavailable for safe worker execution")?;
    sanitize_path_value(&raw, root)
}

pub(crate) fn sanitize_path_value(raw: &OsStr, root: &Path) -> Result<OsString> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut paths = Vec::new();
    for path in std::env::split_paths(raw) {
        if !path.is_absolute() {
            continue;
        }
        let Ok(path) = path.canonicalize() else {
            continue;
        };
        if !path.is_dir() || path.starts_with(&root) || paths.contains(&path) {
            continue;
        }
        paths.push(path);
    }
    if paths.is_empty() {
        bail!(
            "security policy violation: PATH contains no safe absolute directories outside the scan root"
        );
    }
    std::env::join_paths(paths)
        .context("security policy violation: could not construct a safe PATH")
}

fn resolve_worker_program(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
) -> Result<OsString> {
    validate_worker_root_confinement(spec, root)?;
    if spec.adapter.into() == RepositoryAdapter::Python {
        resolve_safe_executable("python3", root).map(PathBuf::into_os_string)
    } else if spec.adapter.into() == AdapterKind::Web {
        resolve_safe_executable("node", root).map(PathBuf::into_os_string)
    } else {
        Ok(spec.program.clone())
    }
}

pub(crate) fn validate_worker_root_confinement<A: Copy + Into<RepositoryAdapter>>(
    spec: &WorkerSpec<A>,
    root: &Path,
) -> Result<()> {
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let artifact = spec.artifact_path.canonicalize().with_context(|| {
        format!(
            "worker artifact {} is unavailable",
            spec.artifact_path.display()
        )
    })?;
    if spec.expected_version.is_none() && artifact.starts_with(&canonical_root) {
        // 埋め込み版の artifact は起動済みの CLI 自身。外部スクリプトを読む
        // 起動や python3 の PATH 検査にはこの例外を適用しない。
        if spec.adapter.into() == RepositoryAdapter::Python
            && spec.program == "python3"
            && spec
                .leading_args
                .iter()
                .eq(PYTHON_FLAGS.into_iter().chain(["-c", PYTHON_SOURCE]))
            && artifact == canonical_current_executable()?
        {
            return Ok(());
        }
        bail!(
            "security policy violation: development worker artifact {} is inside the scan root",
            artifact.display()
        );
    }
    Ok(())
}

pub(crate) fn validate_worker_launch_policy(spec: &WorkerSpec, root: &Path) -> Result<()> {
    resolve_worker_program(spec, root).map(|_| ())
}

pub(crate) fn resolve_safe_executable(name: &str, root: &Path) -> Result<PathBuf> {
    let path = sanitized_path(root)?;
    for directory in std::env::split_paths(&path) {
        for file_name in executable_file_names(name) {
            let candidate = directory.join(file_name);
            let Ok(target) = candidate.canonicalize() else {
                continue;
            };
            if target.starts_with(root) || !is_executable_file(&target) {
                continue;
            }
            // Preserve the invoked name: shims such as rustup dispatch cargo
            // and rustc from argv[0], even though both canonicalize to rustup.
            return Ok(candidate);
        }
    }
    bail!("{name} is unavailable on the sanitized PATH")
}

#[cfg(windows)]
fn executable_file_names(name: &str) -> Vec<OsString> {
    vec![OsString::from(format!("{name}.exe"))]
}

#[cfg(not(windows))]
fn executable_file_names(name: &str) -> Vec<OsString> {
    vec![OsString::from(name)]
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    path.is_file()
        && std::fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(windows)]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
}

pub(crate) struct ProcessTreeGuard {
    #[cfg(unix)]
    process_group: i32,
    #[cfg(windows)]
    job: usize,
    /// Largest resident size the memory watch sampled for the tree, in bytes;
    /// zero until the first sample.  The watch runs on the executor's timer,
    /// so a process that exits before the first tick is never sampled.
    peak_memory_bytes: std::sync::atomic::AtomicU64,
}

impl ProcessTreeGuard {
    async fn wait_for_memory_limit(&self, limit: u64) -> std::io::Result<u64> {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let bytes = self.memory_usage_bytes()?;
            self.peak_memory_bytes
                .fetch_max(bytes, std::sync::atomic::Ordering::Relaxed);
            if bytes > limit {
                return Ok(bytes);
            }
        }
    }

    /// The peak the memory watch observed for this tree, the same measure the
    /// worker memory budget is enforced against, or `None` when the tree was
    /// never sampled.
    pub(crate) fn peak_memory_bytes(&self) -> Option<u64> {
        let bytes = self
            .peak_memory_bytes
            .load(std::sync::atomic::Ordering::Relaxed);
        (bytes > 0).then_some(bytes)
    }

    fn memory_usage_bytes(&self) -> std::io::Result<u64> {
        #[cfg(unix)]
        {
            crate::worker_memory::process_group_memory(self.process_group)
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::JobObjects::{
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                QueryInformationJobObject,
            };
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            let result = unsafe {
                QueryInformationJobObject(
                    self.job as _,
                    JobObjectExtendedLimitInformation,
                    (&raw mut info).cast(),
                    std::mem::size_of_val(&info) as u32,
                    std::ptr::null_mut(),
                )
            };
            if result == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(info.PeakJobMemoryUsed as u64)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "worker memory accounting is unavailable",
            ))
        }
    }

    /// Starts to measure the peak of the next unit.
    fn forget_peak_memory(&self) {
        self.peak_memory_bytes
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn attach(child: &tokio::process::Child) -> Result<Self> {
        #[cfg(unix)]
        {
            let process_group = child.id().context("worker has no process id")? as i32;
            Ok(Self {
                process_group,
                peak_memory_bytes: std::sync::atomic::AtomicU64::new(0),
            })
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::{
                Foundation::CloseHandle,
                System::JobObjects::{
                    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                    SetInformationJobObject,
                },
            };

            let process_handle = child.raw_handle().context("worker has no process handle")?;
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(std::io::Error::last_os_error()).context("create Windows Job Object");
            }
            let configured = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            };
            let assigned =
                configured != 0 && unsafe { AssignProcessToJobObject(job, process_handle) } != 0;
            if !assigned {
                let error = std::io::Error::last_os_error();
                unsafe {
                    CloseHandle(job);
                }
                return Err(error).context("assign worker to Windows Job Object");
            }
            Ok(Self {
                job: job as usize,
                peak_memory_bytes: std::sync::atomic::AtomicU64::new(0),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = child;
            Ok(Self {
                peak_memory_bytes: std::sync::atomic::AtomicU64::new(0),
            })
        }
    }

    pub(crate) fn terminate(&self) {
        #[cfg(unix)]
        unsafe {
            libc::kill(-self.process_group, libc::SIGKILL);
        }
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.job as _, 1);
        }
    }

    pub(crate) fn request_graceful_termination(&self) {
        #[cfg(unix)]
        unsafe {
            libc::kill(-self.process_group, libc::SIGTERM);
        }
        #[cfg(not(unix))]
        {
            // Windows Job Objects do not provide a tree-wide graceful signal.
            // The hard termination path remains bounded by the same grace period.
        }
    }
}

#[cfg(windows)]
impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.job as _);
        }
    }
}

pub(crate) async fn run_probe(
    program: &OsStr,
    arguments: &[OsString],
    root: &Path,
) -> Result<std::process::Output> {
    let cancellation = std::future::pending::<std::io::Result<()>>();
    tokio::pin!(cancellation);
    run_probe_with_signal(program, arguments, root, cancellation.as_mut()).await
}

async fn run_probe_with_cancellation(
    program: &OsStr,
    arguments: &[OsString],
    root: &Path,
    cancellation: &CancellationToken,
) -> Result<std::process::Output> {
    let signal = async {
        cancellation.cancelled().await;
        Ok(())
    };
    tokio::pin!(signal);
    run_probe_with_signal(program, arguments, root, signal.as_mut()).await
}

async fn run_probe_with_signal<F>(
    program: &OsStr,
    arguments: &[OsString],
    root: &Path,
    mut cancellation: std::pin::Pin<&mut F>,
) -> Result<std::process::Output>
where
    F: Future<Output = std::io::Result<()>>,
{
    let neutral_cwd = neutral_working_directory(root)?;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .current_dir(&neutral_cwd.path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.as_std_mut().process_group(0);
    }
    if arguments.starts_with(&PYTHON_FLAGS.map(OsString::from)) {
        command.env("PYTHONDONTWRITEBYTECODE", "1");
    } else {
        copy_safe_environment(&mut command, root)?;
    }

    let mut child = command
        .spawn()
        .with_context(|| format!("failed to start {}", Path::new(program).display()))?;
    let guard = ProcessTreeGuard::attach(&child).context("failed to isolate probe process tree")?;
    let stdout = child.stdout.take().context("probe stdout is unavailable")?;
    let stderr = child.stderr.take().context("probe stderr is unavailable")?;
    let stdout_task = tokio::spawn(read_capped(stdout, 64 * 1024));
    let stderr_task = tokio::spawn(read_capped(stderr, 64 * 1024));
    enum ProbeWait {
        Process(
            std::result::Result<
                std::io::Result<std::process::ExitStatus>,
                tokio::time::error::Elapsed,
            >,
        ),
        Cancelled(std::io::Result<()>),
    }
    let status = match tokio::select! {
        status = timeout(Duration::from_secs(5), child.wait()) => ProbeWait::Process(status),
        signal = cancellation.as_mut() => ProbeWait::Cancelled(signal),
    } {
        ProbeWait::Process(Ok(status)) => status.context("failed to wait for runtime probe")?,
        ProbeWait::Process(Err(_)) => {
            terminate_worker(&mut child, &guard).await;
            bail!("runtime probe timed out after 5 seconds");
        }
        ProbeWait::Cancelled(Ok(())) => {
            terminate_worker(&mut child, &guard).await;
            bail!("runtime probe cancelled");
        }
        ProbeWait::Cancelled(Err(error)) => {
            terminate_worker(&mut child, &guard).await;
            return Err(error).context("failed to listen for runtime probe cancellation");
        }
    };
    guard.terminate();
    let mut errors = Vec::new();
    let (stdout, _) = finish_reader(stdout_task, "probe stdout", &mut errors).await?;
    let (stderr, _) = finish_reader(stderr_task, "probe stderr", &mut errors).await?;
    if !errors.is_empty() {
        bail!(errors.join("; "));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

struct NeutralWorkingDirectory {
    path: PathBuf,
    _temporary: Option<tempfile::TempDir>,
}

fn neutral_working_directory(root: &Path) -> Result<NeutralWorkingDirectory> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let platform_default = platform_neutral_working_directory();
    if let Ok(path) = platform_default.canonicalize()
        && path.is_dir()
        && !path.starts_with(&root)
    {
        return Ok(NeutralWorkingDirectory {
            path,
            _temporary: None,
        });
    }

    let temporary = tempfile::Builder::new()
        .prefix("depgraph-worker-cwd-")
        .tempdir()
        .context("create neutral worker working directory")?;
    let temporary_path = temporary.path().canonicalize()?;
    if !temporary_path.starts_with(&root) {
        return Ok(NeutralWorkingDirectory {
            path: temporary_path,
            _temporary: Some(temporary),
        });
    }

    if let Some(parent) = root.parent()
        && let Ok(path) = parent.canonicalize()
        && path.is_dir()
        && !path.starts_with(&root)
    {
        return Ok(NeutralWorkingDirectory {
            path,
            _temporary: None,
        });
    }
    bail!("security policy violation: no neutral working directory exists outside the scan root")
}

fn platform_neutral_working_directory() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/")
    }
    #[cfg(windows)]
    {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.is_dir())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::env::temp_dir()
    }
}

pub(crate) async fn probe_worker_version_with_cancellation(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    cancellation: &CancellationToken,
) -> Result<String> {
    probe_worker_version_with_cancellation_and_memo(spec, root, cancellation, None).await
}

pub(crate) async fn probe_worker_version_with_cancellation_and_memo(
    spec: &WorkerSpec<impl Copy + Into<RepositoryAdapter>>,
    root: &Path,
    cancellation: &CancellationToken,
    memo: Option<&ToolFingerprintMemo>,
) -> Result<String> {
    let program = resolve_worker_program(spec, root)?;
    if let Some(requirement) = &spec.runtime_requirement {
        let runtime_versions = memo.map(ToolFingerprintMemo::runtime_version_cache);
        let program_path = Path::new(&program);
        if let Some(cached) = runtime_versions
            .as_deref()
            .and_then(|cache| cache.get(program_path))
        {
            verify_node_version(requirement, &cached)?;
        } else {
            let before = runtime_versions
                .as_deref()
                .and_then(|cache| cache.trusted_stamp(program_path));
            let node = run_probe_with_cancellation(
                &program,
                &[OsString::from("--version")],
                root,
                cancellation,
            )
            .await?;
            if !node.status.success() {
                bail!("Node.js runtime version check failed");
            }
            let version = String::from_utf8(node.stdout)
                .context("Node.js runtime returned a non-UTF-8 version")?;
            verify_node_version(requirement, &version)?;
            if let Some(cache) = runtime_versions.as_deref() {
                cache.remember_if_unchanged(program_path, before, &version);
            }
        }
    }
    let mut arguments = spec.leading_args.clone();
    arguments.push(OsString::from("--version"));
    let output = run_probe_with_cancellation(&program, &arguments, root, cancellation).await?;
    if !output.status.success() {
        bail!(
            "worker version handshake failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub(crate) async fn probe_toolchain_version_with_cancellation(
    program: &str,
    argument: &str,
    root: &Path,
    cancellation: &CancellationToken,
) -> Result<String> {
    let mut arguments = Vec::new();
    if program == "python3" {
        arguments.extend(PYTHON_FLAGS.map(OsString::from));
    }
    arguments.push(OsString::from(argument));
    let program = resolve_safe_executable(program, root)?;
    let output =
        run_probe_with_cancellation(program.as_os_str(), &arguments, root, cancellation).await?;
    if !output.status.success() {
        bail!("{program:?} version probe failed");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub fn parse_and_validate_events(
    stdout: &[u8],
    expected_scan_id: &str,
    expected_adapter: &str,
    root: &Path,
    max_line_bytes: usize,
) -> Result<Vec<Value>> {
    let parsed = parse_events_preserving_prefix(
        stdout,
        expected_scan_id,
        expected_adapter,
        root,
        max_line_bytes,
        None,
        Some(false),
    );
    if let Some(error) = parsed.error {
        bail!(error);
    }
    Ok(parsed.events.to_values())
}

/// Rebind a disposable checkpoint to this attempt, then repeat the same
/// adapter-version, safe-mode, path and semantic validation as a live worker.
pub(crate) fn replay_analysis_checkpoint(
    mut events: Vec<Value>,
    spec: &WorkerSpec,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
) -> Result<WorkerOutput> {
    let mut bytes = Vec::new();
    for event in &mut events {
        event["scan_id"] = Value::String(scan_id.to_owned());
        serde_json::to_writer(&mut bytes, event)?;
        bytes.push(b'\n');
        if bytes.len() > config.max_protocol_bytes {
            bail!("analysis checkpoint exceeds the worker output budget");
        }
    }
    // The live worker path bounds compact evidence restoration by the
    // configured protocol budget; a replay must use the same bound (#578).
    let parsed = parse_events_with_expansion_limit(
        &bytes,
        scan_id,
        spec.adapter.name(),
        root,
        config.max_protocol_line_bytes,
        spec.expected_version.as_deref(),
        Some(spec.release_attested),
        config.max_protocol_bytes,
    );
    if let Some(error) = parsed.error {
        bail!("analysis checkpoint validation failed: {error}");
    }
    Ok(WorkerOutput {
        adapter: spec.adapter,
        events: parsed.events,
        stderr: String::new(),
        stderr_truncated: false,
        error: None,
        failure_kind: None,
        security_violation: false,
        peak_memory_bytes: None,
    })
}

/// Rebind and validate a verified checkpoint directly from its compact JSON
/// payload without materializing `Vec<Value>` or re-serializing NDJSON.
pub(crate) fn replay_analysis_checkpoint_raw(
    raw: crate::analysis_checkpoint::RawCheckpointEvents,
    spec: &WorkerSpec,
    root: &Path,
    scan_id: &str,
    config: &ScanConfig,
) -> Result<WorkerOutput> {
    match raw {
        crate::analysis_checkpoint::RawCheckpointEvents::Values(events) => {
            replay_analysis_checkpoint(events, spec, root, scan_id, config)
        }
        crate::analysis_checkpoint::RawCheckpointEvents::RawArray { bytes, events } => {
            let line_limit = config.max_protocol_line_bytes.min(MAX_EVENT_LINE_BYTES);
            let new_scan_id_len = json_string_byte_len(scan_id)?;
            let mut total_bytes = 0_usize;
            let mut budget_exceeded = false;
            let preparation = event_preparation(spec.adapter.name(), Some(spec.release_attested));
            // The event as the worker would write it in this scan, and the
            // length of its line.
            let rebind = |buffer: &mut Vec<u8>,
                          element: &Range<usize>|
             -> Result<(PreparedEvent, usize), String> {
                let element = &bytes[element.clone()];
                let mut event =
                    ProtocolEvent::from_json(element).map_err(|error| error.to_string())?;
                let old_scan_id_len = json_string_byte_len(&event.common().scan_id)
                    .map_err(|error| error.to_string())?;
                set_protocol_event_scan_id(&mut event, scan_id);
                let length = element
                    .len()
                    .saturating_add(new_scan_id_len)
                    .saturating_sub(old_scan_id_len);
                Ok((preparation.prepare(buffer, event, element.len()), length))
            };
            // The checks depend on every earlier event, but decoding one does
            // not.
            let parsed = depgraph_protocol::parallel::map_ahead(
                &events.elements,
                Vec::new,
                rebind,
                |rebound| {
                    let decoded = rebound.enumerate().map_while(|(index, rebound)| {
                        let line_number = index + 1;
                        let (event, length) = match rebound {
                            Ok(rebound) => rebound,
                            Err(error) => {
                                return Some((line_number, DecodedProtocolLine::Malformed(error)));
                            }
                        };
                        total_bytes = total_bytes.saturating_add(length).saturating_add(1);
                        if total_bytes > config.max_protocol_bytes {
                            budget_exceeded = true;
                            return None;
                        }
                        if length > line_limit {
                            return Some((line_number, DecodedProtocolLine::LineTooLong));
                        }
                        Some((line_number, DecodedProtocolLine::Event(event)))
                    });
                    validate_parsed_protocol_events(
                        decoded,
                        &preparation,
                        scan_id,
                        spec.adapter.name(),
                        root,
                        line_limit,
                        spec.expected_version.as_deref(),
                        Some(spec.release_attested),
                        config.max_protocol_bytes,
                        None,
                    )
                },
            );
            if budget_exceeded {
                bail!("analysis checkpoint exceeds the worker output budget");
            }
            if let Some(error) = parsed.error {
                bail!("analysis checkpoint validation failed: {error}");
            }
            let mut exact_total = 0_usize;
            for encoded in parsed.events.as_encoded() {
                let len = encoded.as_json().len();
                if len > line_limit {
                    bail!(
                        "analysis checkpoint validation failed: protocol line exceeds {line_limit} bytes"
                    );
                }
                exact_total = exact_total.saturating_add(len).saturating_add(1);
                if exact_total > config.max_protocol_bytes {
                    bail!("analysis checkpoint exceeds the worker output budget");
                }
            }
            Ok(WorkerOutput {
                adapter: spec.adapter,
                events: parsed.events,
                stderr: String::new(),
                stderr_truncated: false,
                error: None,
                failure_kind: None,
                security_violation: false,
                peak_memory_bytes: None,
            })
        }
    }
}

fn json_string_byte_len(value: &str) -> Result<usize> {
    if value
        .bytes()
        .all(|byte| byte >= 0x20 && byte != b'"' && byte != b'\\')
    {
        return Ok(value.len() + 2);
    }
    Ok(serde_json::to_string(value)?.len())
}

pub(crate) fn set_protocol_event_scan_id(event: &mut ProtocolEvent, scan_id: &str) {
    let common = match event {
        ProtocolEvent::ScanStarted(inner) => &mut inner.common,
        ProtocolEvent::ProfileDeclared(inner) => &mut inner.common,
        ProtocolEvent::NodeUpsert(inner) => &mut inner.common,
        ProtocolEvent::EdgeUpsert(inner) => &mut inner.common,
        ProtocolEvent::DependencySite(inner) => &mut inner.common,
        ProtocolEvent::Diagnostic(inner) => &mut inner.common,
        ProtocolEvent::FileCompleted(inner) => &mut inner.common,
        ProtocolEvent::ProfileCompleted(inner) => &mut inner.common,
        ProtocolEvent::ScanCompleted(inner) => &mut inner.common,
    };
    common.scan_id.clear();
    common.scan_id.push_str(scan_id);
}

#[allow(clippy::large_enum_variant)]
enum DecodedProtocolLine {
    Event(PreparedEvent),
    LineTooLong,
    Malformed(String),
}

#[derive(Debug)]
struct ParsedProtocol {
    events: WorkerEvents,
    error: Option<String>,
    failure_kind: Option<WorkerFailureKind>,
    security_violation: bool,
}

#[derive(Debug)]
struct ParsedDelta {
    delta: Option<ValidatedDelta>,
    error: Option<String>,
    failure_kind: Option<WorkerFailureKind>,
    security_violation: bool,
}

fn parse_delta_events(
    stdout: &[u8],
    request: &WorkerDeltaRequest,
    configured_line_limit: usize,
    expected_adapter_version: Option<&str>,
) -> ParsedDelta {
    let line_limit = configured_line_limit.min(MAX_EVENT_LINE_BYTES);
    if let Some((index, _line)) = stdout
        .split(|byte| *byte == b'\n')
        .enumerate()
        .find(|(_, line)| line.len() > line_limit)
    {
        return ParsedDelta {
            delta: None,
            error: Some(format!(
                "delta protocol line {} exceeds {line_limit} bytes",
                index + 1
            )),
            failure_kind: Some(WorkerFailureKind::OutputLimit),
            security_violation: false,
        };
    }
    let base = match request.base_graph() {
        Ok(base) => base,
        Err(error) => {
            return ParsedDelta {
                delta: None,
                error: Some(format!("invalid worker delta request base: {error}")),
                failure_kind: Some(WorkerFailureKind::MalformedProtocol),
                security_violation: false,
            };
        }
    };
    match validate_delta_ndjson(Cursor::new(stdout), base) {
        Ok(delta) => {
            let common = delta
                .events
                .first()
                .expect("validated delta contains boundary events")
                .common();
            let routing_mismatch =
                common.scan_id != request.scan_id || common.adapter != request.adapter;
            let version_mismatch =
                expected_adapter_version.is_some_and(|expected| common.adapter_version != expected);
            let request_mismatch = delta.base_snapshot_id != request.base_snapshot_id
                || delta.base_graph_digest != request.base_graph_digest
                || delta.scope != request.scope;
            if routing_mismatch || version_mismatch || request_mismatch {
                ParsedDelta {
                    delta: None,
                    error: Some(
                        "security policy violation: delta worker request binding mismatch"
                            .to_owned(),
                    ),
                    failure_kind: Some(WorkerFailureKind::MalformedProtocol),
                    security_violation: expected_adapter_version.is_some(),
                }
            } else {
                ParsedDelta {
                    delta: Some(delta),
                    error: None,
                    failure_kind: None,
                    security_violation: false,
                }
            }
        }
        Err(error) => ParsedDelta {
            delta: None,
            error: Some(format!("invalid worker delta protocol: {error}")),
            failure_kind: Some(match error {
                ProtocolError::LineTooLong { .. } => WorkerFailureKind::OutputLimit,
                _ => WorkerFailureKind::MalformedProtocol,
            }),
            security_violation: false,
        },
    }
}

fn protocol_error_is_security(error: &ProtocolError) -> bool {
    match error {
        ProtocolError::UnsafeScanMode { .. } | ProtocolError::UnsafePath { .. } => true,
        ProtocolError::Invariant(message) => {
            message == "safe-mode scan reports project_code_executed=true"
                || message == "safe-mode coverage reports project_code_executed=true"
                || message == "scan coverage hides project code execution reported by a profile"
                || (message.starts_with("safe-mode profile ")
                    && message.ends_with(" reports project_code_executed=true"))
        }
        _ => false,
    }
}

fn parse_events_preserving_prefix(
    stdout: &[u8],
    expected_scan_id: &str,
    expected_adapter: &str,
    root: &Path,
    configured_line_limit: usize,
    expected_adapter_version: Option<&str>,
    release_attested: Option<bool>,
) -> ParsedProtocol {
    parse_events_with_expansion_limit(
        stdout,
        expected_scan_id,
        expected_adapter,
        root,
        configured_line_limit,
        expected_adapter_version,
        release_attested,
        ScanConfig::default().max_protocol_bytes,
    )
}

/// Parses like [`parse_events_preserving_prefix`]; restoring the compact
/// evidence encoding may add at most `expansion_limit` bytes to the stream.
#[allow(clippy::too_many_arguments)]
fn parse_events_with_expansion_limit(
    stdout: &[u8],
    expected_scan_id: &str,
    expected_adapter: &str,
    root: &Path,
    configured_line_limit: usize,
    expected_adapter_version: Option<&str>,
    release_attested: Option<bool>,
    expansion_limit: usize,
) -> ParsedProtocol {
    let (sender, blocks) = mpsc::channel();
    for block in stream::line_blocks(stdout) {
        // The receiver is still there.
        let _ = sender.send(block);
    }
    drop(sender);
    parse_received_events(
        &blocks,
        expected_scan_id,
        expected_adapter,
        root,
        configured_line_limit,
        expected_adapter_version,
        release_attested,
        expansion_limit,
        None,
    )
}

/// How the events of an adapter are prepared for
/// [`validate_parsed_protocol_events`].
fn event_preparation(adapter: &str, release_attested: Option<bool>) -> EventPreparation {
    EventPreparation::new(
        requests_compact_evidence(adapter),
        !enforces_web_definition_graph(adapter, release_attested),
    )
}

/// Whether the stricter checks of a Web scan apply. They rewrite the typed
/// events after a rejection, so the events stay typed until the end.
fn enforces_web_definition_graph(adapter: &str, release_attested: Option<bool>) -> bool {
    release_attested.is_some() && adapter == "web"
}

/// Parses the stream whose blocks of whole lines arrive in `blocks`, while more
/// of them arrive.
#[allow(clippy::too_many_arguments)]
fn parse_received_events<B: AsRef<[u8]> + Send>(
    blocks: &mpsc::Receiver<B>,
    expected_scan_id: &str,
    expected_adapter: &str,
    root: &Path,
    configured_line_limit: usize,
    expected_adapter_version: Option<&str>,
    release_attested: Option<bool>,
    expansion_limit: usize,
    large_streams: Option<LargeStreams>,
) -> ParsedProtocol {
    let line_limit = configured_line_limit.min(MAX_EVENT_LINE_BYTES);
    let preparation = event_preparation(expected_adapter, release_attested);
    let decode = |buffer: &mut Vec<u8>, line: &[u8]| {
        if line.len() > line_limit {
            return DecodedProtocolLine::LineTooLong;
        }
        match ProtocolEvent::from_json(line) {
            Ok(event) => DecodedProtocolLine::Event(preparation.prepare(buffer, event, line.len())),
            Err(error) => DecodedProtocolLine::Malformed(error.to_string()),
        }
    };
    // The checks depend on every earlier event, but decoding a line does not.
    depgraph_protocol::parallel::map_received_ahead(
        blocks,
        |block| block.as_ref().len(),
        stream::MIN_PARALLEL_BYTES,
        Vec::new,
        |buffer, block| stream::decode_lines(block.as_ref(), |line| decode(buffer, line)),
        |blocks| {
            validate_parsed_protocol_events(
                stream::numbered_lines(blocks),
                &preparation,
                expected_scan_id,
                expected_adapter,
                root,
                line_limit,
                expected_adapter_version,
                release_attested,
                expansion_limit,
                large_streams,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_parsed_protocol_events(
    lines: impl Iterator<Item = (usize, DecodedProtocolLine)>,
    preparation: &EventPreparation,
    expected_scan_id: &str,
    expected_adapter: &str,
    root: &Path,
    line_limit: usize,
    expected_adapter_version: Option<&str>,
    release_attested: Option<bool>,
    expansion_limit: usize,
    large_streams: Option<LargeStreams>,
) -> ParsedProtocol {
    let mut compact_evidence = requests_compact_evidence(expected_adapter)
        .then(|| CompactEvidenceDecoder::with_expansion_limit(expansion_limit));
    let mut parse_error = None;
    let mut failure_kind = None;
    let mut security_violation = false;
    let enforce_web_definition_graph =
        enforces_web_definition_graph(expected_adapter, release_attested);
    // Retain each accepted event once, as compact JSON, instead of as a typed
    // event beside the validator's upsert maps and then as a JSON value
    // (#598). The Web semantic checks below rewrite the typed prefix after a
    // rejection, so a Web stream keeps its typed prefix until the end.
    let retain_typed_prefix = enforce_web_definition_graph;
    let mut validator = if retain_typed_prefix {
        ProtocolValidator::for_safe_scan()
    } else {
        ProtocolValidator::for_safe_scan().without_graph_event_retention()
    };
    let mut accepted = AcceptedEvents::handed_to(large_streams);
    let mut buffer = Vec::new();
    let mut web_profiles = BTreeSet::new();
    let mut web_definition_profiles = BTreeSet::new();
    let mut web_import_type_profiles = BTreeSet::new();
    let mut web_call_profiles = BTreeSet::new();
    let mut web_candidate_call_profiles = BTreeSet::new();
    let mut web_framework_states = std::collections::BTreeMap::new();
    let mut web_framework_node_ids = BTreeSet::new();
    let mut web_semantic_node_ids = BTreeSet::new();
    let mut web_semantic_node_candidate_ids = BTreeSet::new();
    let mut web_semantic_endpoint_ids = BTreeSet::new();
    let mut web_discarded_site_ids = BTreeSet::new();
    let mut saw_web_framework_semantic_delta = false;
    let mut web_framework_failure = false;
    for (line_number, decoded) in lines {
        let mut prepared = match decoded {
            DecodedProtocolLine::Event(event) => event,
            DecodedProtocolLine::LineTooLong => {
                parse_error = Some(format!(
                    "protocol line {line_number} exceeds {line_limit} bytes",
                ));
                failure_kind = Some(WorkerFailureKind::OutputLimit);
                break;
            }
            DecodedProtocolLine::Malformed(error) => {
                parse_error = Some(format!("malformed NDJSON at line {line_number}: {error}"));
                failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                break;
            }
        };
        let line_index = line_number - 1;
        // Expand the compact evidence encoding the core asked the Rust worker
        // for before any check reads the event, so every later check and the
        // store see the ordinary protocol 1.0 event (#578).
        if let Some(decoder) = compact_evidence.as_mut() {
            prepared =
                match prepared.complete(&mut buffer, preparation, decoder, &validator, &accepted) {
                    Ok(completed) => completed,
                    Err(error) => {
                        failure_kind = Some(match error {
                            ProtocolError::ExpansionLimit { .. } => WorkerFailureKind::OutputLimit,
                            _ => WorkerFailureKind::MalformedProtocol,
                        });
                        parse_error = Some(format!(
                            "protocol validation failed at line {}: {error}",
                            line_index + 1
                        ));
                        break;
                    }
                };
        }
        let event = &prepared.event;
        let current_web_semantic_node_id = if enforce_web_definition_graph
            && let ProtocolEvent::NodeUpsert(upsert) = event
            && matches!(upsert.node.kind.as_str(), "symbol" | "type")
        {
            Some(upsert.node.id.clone())
        } else {
            None
        };
        if let Some(node_id) = &current_web_semantic_node_id {
            web_semantic_node_candidate_ids.insert(node_id.clone());
        }
        let current_web_framework_node_id = if enforce_web_definition_graph
            && let ProtocolEvent::NodeUpsert(upsert) = event
            && is_web_framework_semantic_node(&upsert.node)
        {
            Some(upsert.node.id.clone())
        } else {
            None
        };
        if enforce_web_definition_graph && is_web_semantic_delta_event(event) {
            match event {
                ProtocolEvent::EdgeUpsert(upsert) => {
                    web_semantic_endpoint_ids.insert(upsert.edge.source.clone());
                    web_semantic_endpoint_ids.insert(upsert.edge.target.clone());
                }
                ProtocolEvent::DependencySite(site) => {
                    web_semantic_endpoint_ids.insert(site.site.source.clone());
                    web_semantic_endpoint_ids.extend(site.site.target_ids.iter().cloned());
                }
                _ => {}
            }
        }
        let current_site_closure = if enforce_web_definition_graph {
            match event {
                ProtocolEvent::EdgeUpsert(upsert) => upsert.edge.site_id.clone(),
                ProtocolEvent::DependencySite(site) => Some(site.site.id.clone()),
                _ => None,
            }
        } else {
            None
        };
        let current_web_semantic_complete = enforce_web_definition_graph
            && match event {
                ProtocolEvent::ProfileCompleted(completed) => completed
                    .coverage
                    .completeness
                    .contains(&CompletenessLevel::SemanticComplete),
                ProtocolEvent::ScanCompleted(completed) => completed
                    .coverage
                    .completeness
                    .contains(&CompletenessLevel::SemanticComplete),
                _ => false,
            };
        if event.common().scan_id != expected_scan_id {
            if let Some(site_id) = &current_site_closure {
                web_discarded_site_ids.insert(site_id.clone());
            }
            parse_error = Some(format!("scan_id mismatch at line {}", line_index + 1));
            failure_kind = Some(WorkerFailureKind::MalformedProtocol);
            break;
        }
        if expected_adapter_version.is_some() && event.common().protocol_version != "1.0" {
            if let Some(site_id) = &current_site_closure {
                web_discarded_site_ids.insert(site_id.clone());
            }
            parse_error = Some(format!(
                "security policy violation at line {}: protocol_version mismatch: expected 1.0, received {}",
                line_index + 1,
                event.common().protocol_version
            ));
            failure_kind = Some(WorkerFailureKind::MalformedProtocol);
            security_violation = true;
            break;
        }
        if event.common().adapter != expected_adapter {
            if let Some(site_id) = &current_site_closure {
                web_discarded_site_ids.insert(site_id.clone());
            }
            if expected_adapter_version.is_some() {
                parse_error = Some(format!(
                    "security policy violation at line {}: adapter mismatch: expected {}, received {}",
                    line_index + 1,
                    expected_adapter,
                    event.common().adapter
                ));
                security_violation = true;
            } else {
                parse_error = Some(format!("adapter mismatch at line {}", line_index + 1));
            }
            failure_kind = Some(WorkerFailureKind::MalformedProtocol);
            break;
        }
        if expected_adapter_version
            .is_some_and(|expected| event.common().adapter_version != expected)
        {
            if let Some(site_id) = &current_site_closure {
                web_discarded_site_ids.insert(site_id.clone());
            }
            parse_error = Some(format!(
                "security policy violation at line {}: adapter_version mismatch: expected {}, received {}",
                line_index + 1,
                expected_adapter_version.unwrap_or_default(),
                event.common().adapter_version
            ));
            failure_kind = Some(WorkerFailureKind::MalformedProtocol);
            security_violation = true;
            break;
        }
        if let ProtocolEvent::ScanStarted(started) = event {
            if !started.safe_mode || started.project_code_executed {
                parse_error = Some(format!(
                    "security policy violation at line {}: normal scans require safe_mode=true and project_code_executed=false",
                    line_index + 1
                ));
                failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                security_violation = true;
                break;
            }
            let declared_root = PathBuf::from(&started.root)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(&started.root));
            if declared_root != root {
                parse_error = Some(format!(
                    "worker declared scan root {}, expected {}",
                    declared_root.display(),
                    root.display()
                ));
                failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                break;
            }
        }
        if let (Some(release_attested), ProtocolEvent::ProfileDeclared(declared)) =
            (release_attested, event)
        {
            let properties = &declared.profile.properties;
            let web_profile_language =
                expected_adapter != "web" || declared.profile.language == "web";
            let (web_capability, web_capability_violation) = if expected_adapter == "web" {
                match web_semantic_capability(properties) {
                    Ok(capability) => (Some(capability), None),
                    Err(error) => (None, Some(error)),
                }
            } else {
                (None, None)
            };
            let (web_framework_state, web_framework_violation) = if expected_adapter == "web" {
                match web_framework_semantic_state(properties) {
                    Ok(state) => (Some(state), None),
                    Err(error) => (None, Some(error)),
                }
            } else {
                (None, None)
            };
            let (web_framework_completeness_state, web_framework_completeness_violation) =
                if expected_adapter == "web" {
                    match web_framework_completeness_state(properties, &declared.profile.features) {
                        Ok(state) => (Some(state), None),
                        Err(error) => (None, Some(error)),
                    }
                } else {
                    (None, None)
                };
            let expected_gate = match expected_adapter {
                "rust" => Some((
                    "rust_hir_enable_gate",
                    RUST_RELEASE_GATE_PENDING,
                    RUST_RELEASE_GATE_VERIFIED,
                    "Rust",
                )),
                _ => None,
            };
            let mut violation = if !web_profile_language {
                Some("Web worker profile language must be web".to_owned())
            } else if web_capability_violation.is_some() {
                web_capability_violation
            } else if web_framework_violation.is_some() {
                web_framework_failure = true;
                web_framework_violation
            } else if web_framework_completeness_violation.is_some() {
                web_framework_failure = true;
                web_framework_completeness_violation
            } else if expected_adapter == "web"
                && matches!(
                    web_framework_completeness_state,
                    Some(
                        WebFrameworkCompletenessState::Complete
                            | WebFrameworkCompletenessState::Incomplete
                    )
                )
                && web_capability != Some(WebSemanticCapability::DefinitionImportTypeCallGraphV2)
            {
                web_framework_failure = true;
                Some(
                    "Web framework completeness ledger requires the TypeScript v2 import/type/call capability"
                        .to_owned(),
                )
            } else if expected_adapter == "web"
                && matches!(
                    web_framework_completeness_state,
                    Some(WebFrameworkCompletenessState::Complete)
                )
                && web_framework_state != Some(WebFrameworkSemanticState::Emitted)
            {
                web_framework_failure = true;
                Some(
                    "Web worker claimed complete framework semantics without an emitted framework graph"
                        .to_owned(),
                )
            } else if expected_adapter == "web"
                && web_framework_state == Some(WebFrameworkSemanticState::Emitted)
                && matches!(
                    web_framework_completeness_state,
                    Some(
                        WebFrameworkCompletenessState::Legacy
                            | WebFrameworkCompletenessState::NotDetected
                    )
                )
            {
                web_framework_failure = true;
                Some(
                    "Web worker emitted a framework graph without a matching completeness ledger"
                        .to_owned(),
                )
            } else if expected_adapter == "web" {
                let gate = properties
                    .get(TYPESCRIPT_RELEASE_GATE_PROPERTY)
                    .and_then(Value::as_str);
                match (release_attested, gate) {
                    (true, Some(TYPESCRIPT_RELEASE_GATE_VERIFIED))
                    | (false, Some(TYPESCRIPT_RELEASE_GATE_PENDING)) => None,
                    (true, Some(TYPESCRIPT_RELEASE_GATE_PENDING)) => Some(
                        "verified TypeScript release worker reported release-gate-pending"
                            .to_owned(),
                    ),
                    (false, Some(TYPESCRIPT_RELEASE_GATE_VERIFIED)) => Some(
                        "worker reported release-gate-verified without a verified TypeScript release attestation"
                            .to_owned(),
                    ),
                    (true, None) => Some(
                        "verified TypeScript release worker omitted its release gate".to_owned(),
                    ),
                    (false, None) => Some(
                        "development TypeScript worker omitted its release-gate-pending declaration"
                            .to_owned(),
                    ),
                    (attested, Some(value)) => Some(format!(
                        "TypeScript worker reported invalid release gate {value:?}; expected {}",
                        if attested {
                            TYPESCRIPT_RELEASE_GATE_VERIFIED
                        } else {
                            TYPESCRIPT_RELEASE_GATE_PENDING
                        }
                    )),
                }
            } else {
                None
            };
            if violation.is_none() {
                violation = expected_gate.and_then(|(property, pending, verified, label)| {
                    properties
                        .get(property)
                        .and_then(Value::as_str)
                        .and_then(|gate| match (release_attested, gate) {
                            (true, value) if value == pending => Some(format!(
                                "verified {label} release worker reported release-gate-pending"
                            )),
                            (false, value) if value == verified => Some(format!(
                                "worker reported release-gate-verified without a verified {label} release attestation"
                            )),
                            _ => None,
                        })
                });
            }
            for (adapter, property, verified, label) in [
                (
                    "rust",
                    "rust_hir_enable_gate",
                    RUST_RELEASE_GATE_VERIFIED,
                    "Rust",
                ),
                (
                    "web",
                    TYPESCRIPT_RELEASE_GATE_PROPERTY,
                    TYPESCRIPT_RELEASE_GATE_VERIFIED,
                    "TypeScript",
                ),
            ] {
                if adapter != expected_adapter
                    && properties.get(property).and_then(Value::as_str) == Some(verified)
                {
                    violation = Some(format!(
                        "worker reported release-gate-verified without a verified {label} release attestation"
                    ));
                    break;
                }
            }
            let mut web_definition_ready = false;
            if violation.is_none() && expected_adapter == "web" {
                match web_definition_profile_ready(
                    properties,
                    web_capability.expect("validated Web semantic capability"),
                ) {
                    Ok(ready) => web_definition_ready = ready,
                    Err(error) => violation = Some(error),
                }
            }
            if let Some(violation) = violation {
                parse_error = Some(format!(
                    "security policy violation at line {}: {violation}",
                    line_index + 1
                ));
                failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                security_violation = true;
                break;
            }
            if expected_adapter == "web" {
                web_framework_states.insert(
                    declared.profile.id.clone(),
                    web_framework_state.expect("validated framework semantic state"),
                );
                web_profiles.insert(declared.profile.id.clone());
                if web_definition_ready {
                    web_definition_profiles.insert(declared.profile.id.clone());
                    if matches!(
                        web_capability,
                        Some(
                            WebSemanticCapability::DefinitionImportTypeGraphV1
                                | WebSemanticCapability::DefinitionImportTypeCallGraphV1
                                | WebSemanticCapability::DefinitionImportTypeCallGraphV2
                        )
                    ) {
                        web_import_type_profiles.insert(declared.profile.id.clone());
                    }
                    if matches!(
                        web_capability,
                        Some(
                            WebSemanticCapability::DefinitionImportTypeCallGraphV1
                                | WebSemanticCapability::DefinitionImportTypeCallGraphV2
                        )
                    ) {
                        web_call_profiles.insert(declared.profile.id.clone());
                    }
                    if web_capability
                        == Some(WebSemanticCapability::DefinitionImportTypeCallGraphV2)
                    {
                        web_candidate_call_profiles.insert(declared.profile.id.clone());
                    }
                }
            }
        }
        if enforce_web_definition_graph {
            let violation = match event {
                ProtocolEvent::NodeUpsert(upsert)
                    if matches!(upsert.node.kind.as_str(), "symbol" | "type") =>
                {
                    let profile_id = upsert
                        .node
                        .properties
                        .get("profile_id")
                        .and_then(Value::as_str);
                    let language = upsert
                        .node
                        .properties
                        .get("language")
                        .and_then(Value::as_str);
                    if profile_id
                        .is_none_or(|profile_id| !web_definition_profiles.contains(profile_id))
                    {
                        Some(format!(
                            "Web semantic node {} is not authorized by a definition-graph-v1 profile",
                            upsert.node.id
                        ))
                    } else if !matches!(language, Some("typescript" | "javascript")) {
                        Some(format!(
                            "Web semantic node {} must declare language=typescript or javascript",
                            upsert.node.id
                        ))
                    } else {
                        None
                    }
                }
                ProtocolEvent::EdgeUpsert(upsert)
                    if is_web_semantic_delta_event(event)
                        || web_semantic_node_ids.contains(&upsert.edge.source)
                        || web_semantic_node_ids.contains(&upsert.edge.target) =>
                {
                    let edge = &upsert.edge;
                    if edge.phase != Phase::Semantic {
                        Some(format!(
                            "Web semantic relation {} must use phase=semantic",
                            edge.id
                        ))
                    } else if is_web_framework_semantic_delta_event(event) {
                        None
                    } else if is_web_definition_relation_kind(&edge.kind) {
                        if !web_definition_profiles.contains(&edge.profile_id) {
                            Some(format!(
                                "Web semantic edge {} is not authorized by profile {:?}",
                                edge.id, edge.profile_id
                            ))
                        } else if edge.site_id.is_some() {
                            Some(format!(
                                "Web semantic definition relation {} must remain site-less",
                                edge.id
                            ))
                        } else if edge.resolution_status != ResolutionStatus::Resolved
                            || edge.precision != Precision::Exact
                        {
                            Some(format!(
                                "Web semantic definition relation {} must use resolved/exact",
                                edge.id
                            ))
                        } else {
                            None
                        }
                    } else if is_web_semantic_dependency_edge_kind(&edge.kind) {
                        let authorized = if edge.kind == "calls" {
                            web_call_profiles.contains(&edge.profile_id)
                        } else if edge.kind == "may_call" {
                            web_candidate_call_profiles.contains(&edge.profile_id)
                        } else {
                            web_import_type_profiles.contains(&edge.profile_id)
                        };
                        if !authorized {
                            Some(format!(
                                "Web semantic dependency edge {} is not authorized by its declared cumulative semantic capability",
                                edge.id
                            ))
                        } else if edge.site_id.is_none() {
                            Some(format!(
                                "Web semantic dependency edge {} must reference a dependency site",
                                edge.id
                            ))
                        } else {
                            None
                        }
                    } else {
                        Some(format!(
                            "Web semantic profile emitted forbidden semantic edge kind {:?}",
                            edge.kind
                        ))
                    }
                }
                ProtocolEvent::DependencySite(site)
                    if is_web_semantic_delta_event(event)
                        || web_semantic_node_ids.contains(&site.site.source)
                        || site
                            .site
                            .target_ids
                            .iter()
                            .any(|target| web_semantic_node_ids.contains(target))
                        || matches!(
                            site.site.kind.as_str(),
                            "call" | "type_use" | "rust_use" | "rust_reexport"
                        ) =>
                {
                    if is_web_framework_semantic_delta_event(event) {
                        None
                    } else {
                        let authorized = if site.site.kind == "call" {
                            if site.site.resolution_status == ResolutionStatus::Candidates {
                                web_candidate_call_profiles.contains(&site.site.profile_id)
                            } else {
                                web_call_profiles.contains(&site.site.profile_id)
                            }
                        } else {
                            web_import_type_profiles.contains(&site.site.profile_id)
                        };
                        if authorized
                            && is_web_semantic_dependency_site_kind(&site.site.kind)
                            && site
                                .site
                                .evidence
                                .first()
                                .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic)
                        {
                            None
                        } else {
                            Some(format!(
                                "Web semantic profile emitted forbidden semantic dependency site {}",
                                site.site.id
                            ))
                        }
                    }
                }
                _ => None,
            };
            if let Some(violation) = violation {
                record_web_rejected_site_closure(event, &mut web_discarded_site_ids);
                parse_error = Some(format!(
                    "security policy violation at line {}: {violation}",
                    line_index + 1
                ));
                failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                security_violation = true;
                break;
            }
        }
        if enforce_web_definition_graph {
            let violation = match event {
                ProtocolEvent::NodeUpsert(upsert)
                    if is_web_framework_semantic_node(&upsert.node) =>
                {
                    let profile_id = upsert
                        .node
                        .properties
                        .get("profile_id")
                        .and_then(Value::as_str);
                    if profile_id.is_none_or(|profile_id| {
                        web_framework_states.get(profile_id)
                            != Some(&WebFrameworkSemanticState::Emitted)
                    }) {
                        Some(format!(
                            "Web framework semantic node {} is not authorized by an emitted v1 capability",
                            upsert.node.id
                        ))
                    } else {
                        None
                    }
                }
                ProtocolEvent::DependencySite(site)
                    if is_web_framework_semantic_delta_event(event)
                        || web_framework_node_ids.contains(&site.site.source)
                        || site
                            .site
                            .target_ids
                            .iter()
                            .any(|target| web_framework_node_ids.contains(target)) =>
                {
                    if web_framework_states.get(&site.site.profile_id)
                        != Some(&WebFrameworkSemanticState::Emitted)
                        || !is_web_framework_semantic_site_kind(&site.site.kind)
                    {
                        Some(format!(
                            "Web framework semantic site {} is not authorized by an emitted v1 capability",
                            site.site.id
                        ))
                    } else {
                        None
                    }
                }
                ProtocolEvent::EdgeUpsert(upsert)
                    if is_web_framework_semantic_delta_event(event)
                        || web_framework_node_ids.contains(&upsert.edge.source)
                        || web_framework_node_ids.contains(&upsert.edge.target) =>
                {
                    if web_framework_states.get(&upsert.edge.profile_id)
                        != Some(&WebFrameworkSemanticState::Emitted)
                        || upsert.edge.phase != Phase::Semantic
                        || !is_web_framework_semantic_site_kind(&upsert.edge.kind)
                    {
                        Some(format!(
                            "Web framework semantic edge {} is not authorized by an emitted v1 capability",
                            upsert.edge.id
                        ))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(violation) = violation {
                record_web_rejected_site_closure(event, &mut web_discarded_site_ids);
                parse_error = Some(format!(
                    "security policy violation at line {}: {violation}",
                    line_index + 1
                ));
                failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                security_violation = true;
                web_framework_failure = true;
                break;
            }
        }
        let current_web_semantic_delta =
            enforce_web_definition_graph && is_web_semantic_delta_event(event);
        let current_web_framework_semantic_delta =
            enforce_web_definition_graph && is_web_framework_semantic_delta_event(event);
        saw_web_framework_semantic_delta |= current_web_framework_semantic_delta;
        let accepted = (!retain_typed_prefix).then_some(&mut accepted);
        if let Err(error) = prepared.validate(&mut validator, accepted) {
            if let Some(site_id) = current_site_closure {
                web_discarded_site_ids.insert(site_id);
            }
            security_violation = protocol_error_is_security(&error)
                || current_web_semantic_delta
                || current_web_framework_semantic_delta
                || current_web_semantic_complete;
            web_framework_failure |= current_web_framework_semantic_delta;
            parse_error = Some(format!(
                "protocol validation failed at line {}: {error}",
                line_index + 1
            ));
            failure_kind = Some(WorkerFailureKind::MalformedProtocol);
            break;
        }
        if let Some(node_id) = current_web_semantic_node_id {
            web_semantic_node_ids.insert(node_id);
        }
        if let Some(node_id) = current_web_framework_node_id {
            web_framework_node_ids.insert(node_id);
        }
    }
    // The typed events of a Web stream.
    let mut prefix = Vec::new();
    if parse_error.is_none() {
        accepted.finish_handover();
        if !matches!(
            validator.validated_events().last(),
            Some(ProtocolEvent::ScanCompleted(_))
        ) {
            prefix = validator.into_validated_events();
            parse_error = Some(format!(
                "incomplete protocol stream: {}",
                ProtocolError::IncompleteStream
            ));
            failure_kind = Some(WorkerFailureKind::IncompleteProtocol);
        } else {
            match validator.finish() {
                Ok(mut protocol) if enforce_web_definition_graph => {
                    if let Err(error) = validate_cross_language_worker_protocol(&protocol) {
                        parse_error = Some(format!(
                            "security policy violation: invalid cross-language worker closure: {error:#}"
                        ));
                    } else if let Err(error) = validate_semantic_contract(&protocol) {
                        web_framework_failure = saw_web_framework_semantic_delta
                            && semantic_contract_failure_is_framework(&protocol);
                        parse_error = Some(format!(
                            "security policy violation: invalid Web semantic protocol: {error}"
                        ));
                    } else if let Err(error) = validate_web_definition_graph(
                        &protocol,
                        &web_profiles,
                        &web_definition_profiles,
                        &web_import_type_profiles,
                        &web_call_profiles,
                        &web_candidate_call_profiles,
                    ) {
                        parse_error = Some(format!(
                            "security policy violation: invalid Web TypeScript semantic delta: {error}"
                        ));
                    } else if let Err(error) =
                        validate_web_framework_semantic_graph(&protocol, &web_framework_states)
                    {
                        web_framework_failure = true;
                        parse_error = Some(format!(
                            "security policy violation: invalid Web framework semantic delta: {error}"
                        ));
                    }
                    if parse_error.is_some() {
                        failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                        security_violation = true;
                    }
                    prefix = std::mem::take(&mut protocol.events);
                    free_graph(protocol);
                }
                Ok(protocol) => {
                    if let Err(error) = validate_cross_language_worker_protocol(&protocol) {
                        parse_error = Some(format!(
                            "security policy violation: invalid cross-language worker closure: {error:#}"
                        ));
                        failure_kind = Some(WorkerFailureKind::MalformedProtocol);
                        security_violation = true;
                    }
                    free_graph(protocol);
                }
                Err(_) => {
                    unreachable!("scan_completed leaves the protocol validator completed")
                }
            }
        }
    } else {
        prefix = validator.into_validated_events();
    }
    if enforce_web_definition_graph && parse_error.is_some() {
        if web_framework_failure {
            discard_web_framework_delta(&mut prefix);
        } else {
            discard_web_definition_delta(
                &mut prefix,
                &web_semantic_node_ids,
                &web_semantic_node_candidate_ids,
                &web_discarded_site_ids,
                &web_semantic_endpoint_ids,
            );
        }
    }
    let events = if retain_typed_prefix {
        WorkerEvents::from_protocol(&prefix)
    } else {
        accepted.finish()
    };
    ParsedProtocol {
        events,
        error: parse_error,
        failure_kind,
        security_violation,
    }
}

/// The objects of a stream that are worth freeing on another thread.
const LARGE_STREAM_OBJECTS: usize = 10_000;

/// Frees `protocol`. Nothing waits for that after a large stream.
fn free_graph(protocol: ValidatedProtocol) {
    if protocol.nodes.len() + protocol.sites.len() + protocol.edges.len() >= LARGE_STREAM_OBJECTS {
        // Without a thread, it is freed here.
        let _ = std::thread::Builder::new().spawn(move || drop(protocol));
    }
}

#[cfg(test)]
mod tests;
