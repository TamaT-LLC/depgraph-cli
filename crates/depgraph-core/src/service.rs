use std::{
    collections::BTreeSet,
    fmt, fs, io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use depgraph_store::Store;

pub use crate::edge_kind_selection::{
    DEFAULT_STRUCTURAL_EDGE_SELECTION, EdgeKindFilter, EdgeKindFilterError,
    MAX_DEPENDENCY_EDGE_KIND_BYTES, MAX_DEPENDENCY_EDGE_KINDS, STRUCTURAL_EDGE_KINDS,
    StructuralEdgeSelection, is_structural_edge_kind,
};
pub use crate::service_agent::{
    CompletedSnapshotView, CompletedSnapshotsPage, CoverageRecord, CurrentSnapshot,
    CurrentSnapshotAvailability, DepgraphContext, EdgeDirection, EdgeProjection,
    EvidenceProjection, FindNodesPageResult, FindNodesResult, GraphEdgesPageResult,
    GraphEvidencePageResult, GraphSitesPageResult, MAX_FIND_NODES_QUERY_BYTES,
    NamedCompletedSnapshot, NodeDetailProjection, NodeMatchMode, NodeProjection, SiteProjection,
};
// Import groups of agent_edges_list detail=imports and the graph_fan_in_list
// ranking (Issue #566).
pub use crate::service_agent::{
    DEFAULT_IMPORT_GROUP_EDGE_KINDS, FanInEntry, FanInRanking, GraphImportGroupsPageResult,
    GraphNodeFields, ImportGroupProjection, MAX_IMPORT_GROUP_NAMES,
};
pub use crate::service_artifacts::{
    ClosedChangedRecord, ClosedRecordDiff, DEFAULT_GRAPH_EXPORT_MAX_EDGES,
    DEFAULT_GRAPH_EXPORT_MAX_NODES, ExportTextSize, GRAPH_EXPORT_SERVICE_SCHEMA_VERSION,
    GraphExportFormat, GraphExportRequest, GraphExportResult, MAX_GRAPH_EXPORT_EDGES,
    MAX_GRAPH_EXPORT_NODES, MAX_LOCAL_GRAPH_EXPORT_EDGES, MAX_LOCAL_GRAPH_EXPORT_NODES,
    MAX_SHARED_ARTIFACT_ITEMS, MAX_SHARED_ARTIFACT_WORK_ITEMS,
    POLICY_EVALUATION_SERVICE_SCHEMA_VERSION, PolicyEvaluateRequest, PolicyEvaluationResult,
    RecordChangeSummary, RenameSummary, SNAPSHOT_DIFF_SERVICE_SCHEMA_VERSION,
    ServicePolicyAnnotation, ServicePolicyApiChange, ServicePolicyResult, ServicePolicySuppression,
    ServicePolicyViolation, SnapshotDiffCoverage, SnapshotDiffEdge, SnapshotDiffEvidence,
    SnapshotDiffFilters, SnapshotDiffNode, SnapshotDiffProfile, SnapshotDiffRename,
    SnapshotDiffRequest, SnapshotDiffResult, SnapshotDiffSite, SnapshotDiffSummary,
};
pub use crate::service_bounded::{
    BoundedQueryMode, BoundedQueryRequest, BoundedQueryServiceResult,
    RuntimeTraceSourcePrevalidation, RuntimeTraceSourceRequest, RuntimeValidateRequest,
    RuntimeValidateServiceResult, ServiceSnapshotSelector,
};
pub use crate::service_build::{ResolveBuildRequest, ResolveBuildServiceOutcome};
pub use crate::service_graph::{
    AnalysisDegradation, ChangedSetImpactRequest, ChangedSetImpactServiceResult, CyclesRequest,
    CyclesResult, DependenciesRequest, DependenciesResult, DependencyDirection, ExplainPathRequest,
    ExplainPathResult, ImpactRequest, ImpactServiceResult, MAX_ANALYSIS_DEGRADATION_REASONS,
    MAX_ANALYSIS_DEGRADATIONS, RUST_SYNTAX_ONLY_ANALYSIS_MODE, RUST_SYNTAX_ONLY_FALLBACK_REASON,
    UnresolvedPageServiceResult, UnresolvedRequest, UnresolvedServiceResult,
    snapshot_analysis_degradations,
};
pub use crate::service_health::{
    HealthAuditReadScope, HealthAuditRequest, HealthAuditResult, HealthCoverageOverview,
    HealthFindingGetRequest, HealthFindingsRequest, HealthFindingsResult, HealthHotspotsPageResult,
    HealthHotspotsRequest, HealthHotspotsResult, HealthSummaryRequest, HealthSummaryResult,
    PinnedHealthSnapshot, health_range_limits,
};
pub use crate::service_lifecycle::{DoctorRequest, DoctorResponse, ProfilePlanRequest};
pub use crate::service_limits::{
    MAX_CYCLE_NODE_IDS, MAX_DEPENDENCY_PATH_STEPS, MAX_GRAPH_EVIDENCE_ITEMS,
    MAX_GRAPH_PHASE_COVERAGE_ITEMS, MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
    MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS, MAX_HEALTH_BLOCKERS_PER_FINDING, MAX_HEALTH_CHURN_COMMITS,
    MAX_HEALTH_EVIDENCE_PER_FINDING, MAX_HEALTH_FILTER_ITEMS, MAX_HEALTH_FINDINGS,
    MAX_HEALTH_MANIFEST_BYTES, MAX_HEALTH_MANIFESTS, MAX_HEALTH_PLANNER_ROWS,
    MAX_HEALTH_RANGE_CHECKPOINT_BYTES, MAX_HEALTH_RANGE_RESPLIT_DEPTH, MAX_HEALTH_RANGES,
    MAX_HEALTH_REMEDIATIONS_PER_FINDING, MAX_HEALTH_SUPPRESSIONS_PER_FINDING,
    MAX_HEALTH_TOTAL_MANIFEST_BYTES, MAX_HOTSPOT_PATH_BYTES, MAX_IMPACT_MATERIALIZED_PATH_STEPS,
    MAX_UNRESOLVED_CORRELATION_REASONS, MAX_UNRESOLVED_PHASES,
};
pub use crate::service_repository::{
    DeferredExportFileCompletion, DeferredExportFileRecovery, ExportFileRequest, ExportFileResult,
    MAX_REPOSITORY_PATH_BYTES, MAX_REPOSITORY_PATH_COMPONENT_BYTES, MAX_REPOSITORY_PATH_COMPONENTS,
    OpenedRepositoryFile, RepositoryFileError, RepositoryInitRequest, RepositoryInitResult,
    RepositoryOutputPrecondition, RepositoryOverwritePolicy, RepositoryPathError,
    RepositoryPathSelector, RepositoryRelativePath,
};
pub use crate::service_snapshot::{
    PartialSnapshotMetadata, ResolvedSnapshotId, SnapshotLocator, SnapshotReadRequest,
};
pub use crate::service_store_write::{
    DeferredRuntimeImportCompletion, DeferredRuntimeImportRecovery,
    DeferredRuntimeImportServiceOutcome, DeferredScanCompletion, DeferredScanRecovery,
    DeferredScanServiceOutcome, RuntimeImportDurableBinding, RuntimeImportPreparation,
    RuntimeImportServiceOutcome, ScanRequest, ScanServiceOutcome, SnapshotNameCreateRequest,
    SnapshotNameCreateSelector,
};

pub const DEPGRAPH_SERVICE_LIMITS_VERSION: &str = "depgraph-service-limits-v1";
pub const DEFAULT_SERVICE_MAX_INLINE_INPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_SERVICE_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_SERVICE_PAGE_ITEMS: usize = 100;
pub const DEFAULT_SERVICE_MAX_PAGE_ITEMS: usize = 1_000;
/// Suffix appended to the graph-store path for the durable operation journal.
pub const OPERATION_JOURNAL_SUFFIX: &str = ".operations.sqlite";
/// Suffix appended to the operation-journal path for the runner purge guard.
pub const RUNNER_PURGE_LOCK_SUFFIX: &str = ".runner-purge-lock";

pub type DepgraphServiceResult<T> = Result<T, DepgraphServiceError>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DepgraphCapability {
    Read,
    StoreWrite,
    RepositoryWrite,
    DaemonControl,
    ProjectExec,
}

impl DepgraphCapability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::StoreWrite => "store_write",
            Self::RepositoryWrite => "repository_write",
            Self::DaemonControl => "daemon_control",
            Self::ProjectExec => "project_exec",
        }
    }
}

impl std::fmt::Display for DepgraphCapability {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepgraphCapabilitySet {
    values: BTreeSet<DepgraphCapability>,
}

impl DepgraphCapabilitySet {
    pub fn try_new(
        capabilities: impl IntoIterator<Item = DepgraphCapability>,
    ) -> DepgraphServiceResult<Self> {
        let mut values = BTreeSet::new();
        for capability in capabilities {
            if !values.insert(capability) {
                return Err(
                    DepgraphServiceConfigurationError::DuplicateCapability { capability }.into(),
                );
            }
        }
        validate_capabilities(&values)?;
        Ok(Self { values })
    }

    #[must_use]
    pub fn read_only() -> Self {
        Self {
            values: BTreeSet::from([DepgraphCapability::Read]),
        }
    }

    #[must_use]
    pub fn contains(&self, capability: DepgraphCapability) -> bool {
        self.values.contains(&capability)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = DepgraphCapability> + '_ {
        self.values.iter().copied()
    }

    #[must_use]
    pub fn contains_all(&self, required: &[DepgraphCapability]) -> bool {
        required.iter().all(|capability| self.contains(*capability))
    }
}

fn validate_capabilities(values: &BTreeSet<DepgraphCapability>) -> DepgraphServiceResult<()> {
    if !values.contains(&DepgraphCapability::Read) {
        return Err(DepgraphServiceConfigurationError::MissingCapability {
            capability: DepgraphCapability::Read,
        }
        .into());
    }
    for capability in [
        DepgraphCapability::DaemonControl,
        DepgraphCapability::ProjectExec,
    ] {
        if values.contains(&capability) && !values.contains(&DepgraphCapability::StoreWrite) {
            return Err(
                DepgraphServiceConfigurationError::MissingCapabilityDependency {
                    capability,
                    requires: DepgraphCapability::StoreWrite,
                }
                .into(),
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepgraphServiceLimit {
    InlineInputBytes,
    OutputBytes,
    DefaultPageItems,
    MaxPageItems,
}

impl DepgraphServiceLimit {
    const fn as_str(self) -> &'static str {
        match self {
            Self::InlineInputBytes => "inline_input_bytes",
            Self::OutputBytes => "output_bytes",
            Self::DefaultPageItems => "default_page_items",
            Self::MaxPageItems => "max_page_items",
        }
    }
}

impl std::fmt::Display for DepgraphServiceLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepgraphServiceLimits {
    version: String,
    max_inline_input_bytes: usize,
    max_output_bytes: usize,
    default_page_items: usize,
    max_page_items: usize,
}

impl DepgraphServiceLimits {
    pub fn try_new(
        version: impl Into<String>,
        max_inline_input_bytes: usize,
        max_output_bytes: usize,
        default_page_items: usize,
        max_page_items: usize,
    ) -> DepgraphServiceResult<Self> {
        let version = version.into();
        if version != DEPGRAPH_SERVICE_LIMITS_VERSION {
            return Err(
                DepgraphServiceConfigurationError::UnsupportedLimitsVersion { version }.into(),
            );
        }
        for (limit, value) in [
            (
                DepgraphServiceLimit::InlineInputBytes,
                max_inline_input_bytes,
            ),
            (DepgraphServiceLimit::OutputBytes, max_output_bytes),
            (DepgraphServiceLimit::DefaultPageItems, default_page_items),
            (DepgraphServiceLimit::MaxPageItems, max_page_items),
        ] {
            if value == 0 {
                return Err(DepgraphServiceConfigurationError::ZeroLimit { limit }.into());
            }
        }
        if default_page_items > max_page_items {
            return Err(DepgraphServiceConfigurationError::InvalidPageLimits.into());
        }
        Ok(Self {
            version,
            max_inline_input_bytes,
            max_output_bytes,
            default_page_items,
            max_page_items,
        })
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    #[must_use]
    pub const fn max_inline_input_bytes(&self) -> usize {
        self.max_inline_input_bytes
    }

    #[must_use]
    pub const fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    #[must_use]
    pub const fn default_page_items(&self) -> usize {
        self.default_page_items
    }

    #[must_use]
    pub const fn max_page_items(&self) -> usize {
        self.max_page_items
    }
}

impl Default for DepgraphServiceLimits {
    fn default() -> Self {
        Self {
            version: DEPGRAPH_SERVICE_LIMITS_VERSION.to_owned(),
            max_inline_input_bytes: DEFAULT_SERVICE_MAX_INLINE_INPUT_BYTES,
            max_output_bytes: DEFAULT_SERVICE_MAX_OUTPUT_BYTES,
            default_page_items: DEFAULT_SERVICE_PAGE_ITEMS,
            max_page_items: DEFAULT_SERVICE_MAX_PAGE_ITEMS,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepgraphServiceConfig {
    canonical_root: PathBuf,
    logical_repository_id: String,
    root_identity: crate::service_repository::RepositoryFileIdentity,
    store_path: PathBuf,
    store_parent_identity: Option<crate::service_repository::RepositoryFileIdentity>,
    capabilities: DepgraphCapabilitySet,
    limits: DepgraphServiceLimits,
    dedicated_store_reads: bool,
    enclosing_build_base: bool,
}

/// Opaque server-side seal for one exact repository root.
///
/// This type exists for trusted service components that must persist and
/// revalidate repository authority. It intentionally exposes neither the
/// canonical path nor the platform file identity used to derive the seal.
#[doc(hidden)]
#[derive(Clone, Eq, PartialEq)]
pub struct RepositoryRootSeal {
    canonical_root: PathBuf,
    root_identity: crate::service_repository::RepositoryFileIdentity,
    binding_digest: [u8; 32],
}

impl RepositoryRootSeal {
    fn new(
        canonical_root: &Path,
        root_identity: &crate::service_repository::RepositoryFileIdentity,
    ) -> Self {
        use sha2::{Digest as _, Sha256};

        let path = canonical_root.as_os_str().as_encoded_bytes();
        let mut digest = Sha256::new();
        digest.update(b"depgraph-repository-root-seal-v1\0");
        digest.update((path.len() as u64).to_le_bytes());
        digest.update(path);
        digest.update(root_identity.opaque_bytes());
        Self {
            canonical_root: canonical_root.to_path_buf(),
            root_identity: *root_identity,
            binding_digest: digest.finalize().into(),
        }
    }

    /// Return only the opaque digest suitable for durable server metadata.
    #[must_use]
    pub const fn binding_digest(&self) -> [u8; 32] {
        self.binding_digest
    }

    /// Re-open and compare the canonical path and platform file identity.
    #[must_use]
    pub fn matches_live_root(&self) -> bool {
        canonical_repository_root(&self.canonical_root).is_ok_and(|(canonical_root, identity)| {
            canonical_root == self.canonical_root && identity == self.root_identity
        })
    }
}

impl DepgraphServiceConfig {
    pub fn new(
        root: impl AsRef<Path>,
        store_path: impl AsRef<Path>,
        capabilities: DepgraphCapabilitySet,
        limits: DepgraphServiceLimits,
    ) -> DepgraphServiceResult<Self> {
        validate_capabilities(&capabilities.values)?;
        let (canonical_root, root_identity) = canonical_repository_root(root.as_ref())?;
        let logical_repository_id = logical_repository_id(&canonical_root);
        let store_path = fixed_store_path(store_path.as_ref())?;
        let store_parent_identity = store_parent_identity(&store_path)?;
        Ok(Self {
            canonical_root,
            logical_repository_id,
            root_identity,
            store_path,
            store_parent_identity,
            capabilities,
            limits,
            dedicated_store_reads: false,
            enclosing_build_base: false,
        })
    }

    /// Let reads follow the only scan root of a dedicated Store.
    ///
    /// For a caller whose user named the Store explicitly and whose repository
    /// root is only the working directory. A Store that records more than one
    /// scan root stays bound to this configuration's root. Hosts that serve one
    /// fixed repository, such as the MCP server, must leave this off.
    #[must_use]
    pub const fn with_dedicated_store_reads(mut self) -> Self {
        self.dedicated_store_reads = true;
        self
    }

    pub(crate) const fn dedicated_store_reads(&self) -> bool {
        self.dedicated_store_reads
    }

    /// Let a build use a current scan whose root encloses this configuration's root.
    ///
    /// For the CLI, where the user names one package of a scanned monorepo as
    /// the build target. Hosts that serve one fixed repository, such as the MCP
    /// server and its operation runner, must leave this off: the enclosing scan
    /// belongs to a repository they cannot otherwise read.
    #[must_use]
    pub const fn with_enclosing_build_base(mut self) -> Self {
        self.enclosing_build_base = true;
        self
    }

    pub(crate) const fn enclosing_build_base(&self) -> bool {
        self.enclosing_build_base
    }

    #[must_use]
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    /// Portable process-local repository identity exposed to service consumers.
    ///
    /// This value is never an absolute filesystem path.
    #[must_use]
    pub fn logical_repository_id(&self) -> &str {
        &self.logical_repository_id
    }

    pub(crate) const fn root_identity(&self) -> &crate::service_repository::RepositoryFileIdentity {
        &self.root_identity
    }

    #[must_use]
    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    pub(crate) const fn store_parent_identity(
        &self,
    ) -> Option<&crate::service_repository::RepositoryFileIdentity> {
        self.store_parent_identity.as_ref()
    }

    #[must_use]
    pub const fn capabilities(&self) -> &DepgraphCapabilitySet {
        &self.capabilities
    }

    #[must_use]
    pub const fn limits(&self) -> &DepgraphServiceLimits {
        &self.limits
    }

    /// Derive an opaque server-side authority seal from this validated config.
    #[doc(hidden)]
    #[must_use]
    pub fn repository_root_seal(&self) -> RepositoryRootSeal {
        RepositoryRootSeal::new(&self.canonical_root, &self.root_identity)
    }
}

fn logical_repository_id(canonical_root: &Path) -> String {
    let candidate = canonical_root.file_name().and_then(std::ffi::OsStr::to_str);
    if let Some(candidate) = candidate
        && !candidate.is_empty()
        && candidate.len() <= 128
        && candidate
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && candidate.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'+' | b'-')
        })
    {
        return candidate.to_owned();
    }

    use sha2::{Digest as _, Sha256};
    format!(
        "repository:sha256:{:x}",
        Sha256::digest(canonical_root.as_os_str().as_encoded_bytes())
    )
}

fn canonical_repository_root(
    root: &Path,
) -> DepgraphServiceResult<(PathBuf, crate::service_repository::RepositoryFileIdentity)> {
    let canonical = root.canonicalize().map_err(|source| {
        DepgraphServiceError::from(DepgraphServiceConfigurationError::RootUnavailable { source })
    })?;
    let metadata = fs::metadata(&canonical).map_err(|source| {
        DepgraphServiceError::from(DepgraphServiceConfigurationError::RootUnavailable { source })
    })?;
    if !metadata.is_dir() {
        return Err(DepgraphServiceConfigurationError::RootNotDirectory.into());
    }
    let identity =
        crate::service_repository::repository_root_identity(&canonical).map_err(|error| {
            DepgraphServiceError::from(DepgraphServiceConfigurationError::RootUnavailable {
                source: io::Error::other(error),
            })
        })?;
    Ok((canonical, identity))
}

fn fixed_store_path(path: &Path) -> DepgraphServiceResult<PathBuf> {
    if !path.is_absolute() {
        return Err(DepgraphServiceConfigurationError::StorePathNotAbsolute.into());
    }
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(DepgraphServiceConfigurationError::StorePathContainsParentTraversal.into());
    }
    if path.file_name().is_none() {
        return Err(DepgraphServiceConfigurationError::StorePathInvalid.into());
    }

    let mut cursor = path;
    let mut missing_components = Vec::new();
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) => {
                if missing_components.is_empty() && metadata.file_type().is_symlink() {
                    return Err(DepgraphServiceConfigurationError::StorePathIsSymlink.into());
                }
                let canonical = cursor.canonicalize().map_err(|source| {
                    DepgraphServiceError::from(
                        DepgraphServiceConfigurationError::StorePathUnavailable { source },
                    )
                })?;
                let canonical_metadata = fs::metadata(&canonical).map_err(|source| {
                    DepgraphServiceError::from(
                        DepgraphServiceConfigurationError::StorePathUnavailable { source },
                    )
                })?;
                if missing_components.is_empty() {
                    if !canonical_metadata.is_file() {
                        return Err(DepgraphServiceConfigurationError::StorePathNotFile.into());
                    }
                } else if !canonical_metadata.is_dir() {
                    return Err(
                        DepgraphServiceConfigurationError::StorePathAncestorNotDirectory.into(),
                    );
                }
                let mut fixed = canonical;
                for component in missing_components.iter().rev() {
                    fixed.push(component);
                }
                return Ok(fixed);
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let Some(component) = cursor.file_name() else {
                    return Err(DepgraphServiceConfigurationError::StorePathInvalid.into());
                };
                missing_components.push(component.to_owned());
                let Some(parent) = cursor.parent() else {
                    return Err(DepgraphServiceConfigurationError::StorePathInvalid.into());
                };
                cursor = parent;
            }
            Err(source) => {
                return Err(
                    DepgraphServiceConfigurationError::StorePathUnavailable { source }.into(),
                );
            }
        }
    }
}

fn store_parent_identity(
    store_path: &Path,
) -> DepgraphServiceResult<Option<crate::service_repository::RepositoryFileIdentity>> {
    let parent = store_path
        .parent()
        .ok_or(DepgraphServiceConfigurationError::StorePathInvalid)?;
    match fs::metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {
            crate::service_repository::repository_root_identity(parent)
                .map(Some)
                .map_err(|error| {
                    DepgraphServiceError::from(
                        DepgraphServiceConfigurationError::StorePathUnavailable {
                            source: io::Error::other(error),
                        },
                    )
                })
        }
        Ok(_) => Err(DepgraphServiceConfigurationError::StorePathAncestorNotDirectory.into()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => {
            Err(DepgraphServiceConfigurationError::StorePathUnavailable { source }.into())
        }
    }
}

#[derive(Clone)]
pub struct DepgraphService {
    config: Arc<DepgraphServiceConfig>,
}

impl DepgraphService {
    #[must_use]
    pub fn new(config: DepgraphServiceConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    #[must_use]
    pub fn config(&self) -> &DepgraphServiceConfig {
        &self.config
    }

    #[must_use]
    pub fn read_store_factory(&self) -> RequestReadStoreFactory {
        RequestReadStoreFactory {
            config: Arc::clone(&self.config),
        }
    }

    pub fn execute_mutating<U>(&self, use_case: U) -> DepgraphServiceResult<U::Output>
    where
        U: DepgraphMutatingUseCase,
    {
        for required in U::KIND.required_capabilities() {
            if !self.config.capabilities.contains(*required) {
                return Err(DepgraphServiceError::CapabilityDenied {
                    required: *required,
                });
            }
        }
        let mut store = if U::KIND.opens_store() {
            Some(
                Store::open(&self.config.store_path)
                    .map_err(|source| DepgraphServiceError::MutatingStoreUnavailable { source })?,
            )
        } else {
            None
        };
        let mut context = DepgraphMutatingContext {
            config: &self.config,
            kind: U::KIND,
            store: store.as_mut(),
        };
        use_case.execute(&mut context)
    }
}

#[derive(Clone)]
pub struct RequestReadStoreFactory {
    config: Arc<DepgraphServiceConfig>,
}

impl RequestReadStoreFactory {
    pub fn open(&self) -> DepgraphServiceResult<RequestReadStore> {
        let store = Store::open_read_only(&self.config.store_path)
            .map_err(|source| DepgraphServiceError::ReadStoreUnavailable { source })?;
        Ok(RequestReadStore { store })
    }

    pub(crate) fn open_for_migration(&self) -> DepgraphServiceResult<RequestReadStore> {
        let store = Store::open_read_only_for_migration(&self.config.store_path)
            .map_err(|source| DepgraphServiceError::ReadStoreUnavailable { source })?;
        Ok(RequestReadStore { store })
    }
}

pub struct RequestReadStore {
    store: Store,
}

impl RequestReadStore {
    /// Returns the request-owned store handle.
    ///
    /// Some legacy `Store` query APIs take `&mut self` for prepared-statement
    /// caches or best-effort persistent cache touches. This connection is
    /// opened with SQLite's read-only flag, so those persistent writes fail
    /// closed and cannot mutate the store.
    pub fn store(&mut self) -> &mut Store {
        &mut self.store
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepgraphMutatingUseCaseKind {
    Store,
    Repository,
    Daemon,
    ProjectExecution,
}

impl DepgraphMutatingUseCaseKind {
    #[must_use]
    pub const fn required_capabilities(self) -> &'static [DepgraphCapability] {
        match self {
            Self::Store => &[DepgraphCapability::Read, DepgraphCapability::StoreWrite],
            Self::Repository => &[
                DepgraphCapability::Read,
                DepgraphCapability::RepositoryWrite,
            ],
            Self::Daemon => &[
                DepgraphCapability::Read,
                DepgraphCapability::StoreWrite,
                DepgraphCapability::DaemonControl,
            ],
            Self::ProjectExecution => &[
                DepgraphCapability::Read,
                DepgraphCapability::StoreWrite,
                DepgraphCapability::ProjectExec,
            ],
        }
    }

    const fn opens_store(self) -> bool {
        !matches!(self, Self::Repository)
    }
}

pub trait DepgraphMutatingUseCase {
    type Output;

    const KIND: DepgraphMutatingUseCaseKind;

    fn execute(
        self,
        context: &mut DepgraphMutatingContext<'_>,
    ) -> DepgraphServiceResult<Self::Output>;
}

pub struct DepgraphMutatingContext<'a> {
    config: &'a DepgraphServiceConfig,
    kind: DepgraphMutatingUseCaseKind,
    store: Option<&'a mut Store>,
}

impl DepgraphMutatingContext<'_> {
    #[must_use]
    pub const fn kind(&self) -> DepgraphMutatingUseCaseKind {
        self.kind
    }

    #[must_use]
    pub fn canonical_root(&self) -> &Path {
        self.config.canonical_root()
    }

    #[must_use]
    pub fn store_path(&self) -> &Path {
        self.config.store_path()
    }

    pub fn store(&mut self) -> Option<&mut Store> {
        self.store.as_deref_mut()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepgraphServiceErrorCategory {
    Configuration,
    Authorization,
    Input,
    NotFound,
    Conflict,
    Resource,
    Cancelled,
    Store,
    Integrity,
    Internal,
}

#[derive(Debug, thiserror::Error)]
pub enum DepgraphServiceError {
    #[error("invalid service configuration: {reason}")]
    InvalidConfiguration {
        #[source]
        reason: DepgraphServiceConfigurationError,
    },
    #[error("required capability is not enabled: {required}")]
    CapabilityDenied { required: DepgraphCapability },
    #[error("invalid repository-relative path: {reason}")]
    InvalidRepositoryPath { reason: RepositoryPathError },
    #[error("repository file access failed: {reason}")]
    RepositoryFile { reason: RepositoryFileError },
    #[error("invalid service input")]
    InvalidInput,
    #[error("profile plan input is invalid")]
    ProfilePlan {
        #[source]
        source: anyhow::Error,
    },
    #[error("profile plan input violates the repository security boundary")]
    ProfilePlanSecurity {
        #[source]
        source: anyhow::Error,
    },
    // The source is exposed through `#[source]`; interpolating it here as well
    // would print the selector diagnostic twice in `{error:#}` chains.
    #[error("graph query is invalid")]
    GraphQuery {
        #[source]
        source: anyhow::Error,
    },
    #[error("bounded query input is invalid: {diagnostic}")]
    BoundedQueryInput {
        #[source]
        diagnostic: crate::QueryDiagnostic,
    },
    #[error("QUERY_REJECTED: query_plan_budget_exceeded")]
    QueryRejected,
    #[error("runtime trace input is invalid: {source}")]
    RuntimeTraceInput {
        #[source]
        source: anyhow::Error,
    },
    #[error("project execution failed: {source}")]
    ProjectExecution {
        #[source]
        source: anyhow::Error,
    },
    #[error("policy input is invalid")]
    PolicyInput,
    /// `InvalidInput` for a numeric request argument outside its accepted
    /// range, naming the argument and the range (Issue #617).
    #[error("invalid service input: {argument} must be in {minimum}..={maximum}")]
    ArgumentOutOfRange {
        argument: &'static str,
        minimum: u64,
        maximum: u64,
    },
    #[error("requested service resource was not found")]
    NotFound,
    #[error("request conflicts with the current service state")]
    Conflict,
    #[error("another store writer is already running for store")]
    StoreWriterConflict,
    #[error("current snapshot source revision does not match the repository worktree HEAD")]
    SnapshotWorktreeMismatch,
    #[error("request exhausted a service resource limit")]
    ResourceExhausted,
    /// `ResourceExhausted` with the bound that was hit, so a caller can tell
    /// which limit to widen or which argument to narrow (Issue #565).
    #[error("request exhausted a service resource limit: {limit}={maximum}{}", observed_suffix(*.observed))]
    ResourceLimitExceeded {
        limit: DepgraphResourceLimit,
        maximum: u64,
        /// Work counted when the request stopped, when known.
        observed: Option<u64>,
    },
    #[error("inline graph export exceeds the configured service output limit")]
    InlineExportTooLarge { maximum: usize },
    #[error("request was cancelled")]
    Cancelled,
    #[error("read-only store is unavailable")]
    ReadStoreUnavailable {
        #[source]
        source: anyhow::Error,
    },
    #[error("mutating store is unavailable")]
    MutatingStoreUnavailable {
        #[source]
        source: anyhow::Error,
    },
    #[error("store operation failed")]
    StoreOperation {
        #[source]
        source: anyhow::Error,
    },
    #[error("service integrity validation failed")]
    Integrity,
    #[error("internal service failure")]
    Internal,
}

impl DepgraphServiceError {
    #[must_use]
    pub const fn category(&self) -> DepgraphServiceErrorCategory {
        match self {
            Self::InvalidConfiguration { .. } => DepgraphServiceErrorCategory::Configuration,
            Self::CapabilityDenied { .. } => DepgraphServiceErrorCategory::Authorization,
            Self::InvalidRepositoryPath { .. }
            | Self::InvalidInput
            | Self::ArgumentOutOfRange { .. }
            | Self::ProfilePlan { .. }
            | Self::GraphQuery { .. }
            | Self::BoundedQueryInput { .. }
            | Self::RuntimeTraceInput { .. }
            | Self::PolicyInput => DepgraphServiceErrorCategory::Input,
            Self::ProjectExecution { .. } => DepgraphServiceErrorCategory::Integrity,
            Self::RepositoryFile { reason } => reason.category(),
            Self::NotFound => DepgraphServiceErrorCategory::NotFound,
            Self::Conflict | Self::StoreWriterConflict => DepgraphServiceErrorCategory::Conflict,
            Self::SnapshotWorktreeMismatch => DepgraphServiceErrorCategory::Input,
            Self::QueryRejected
            | Self::ResourceExhausted
            | Self::ResourceLimitExceeded { .. }
            | Self::InlineExportTooLarge { .. } => DepgraphServiceErrorCategory::Resource,
            Self::Cancelled => DepgraphServiceErrorCategory::Cancelled,
            Self::ReadStoreUnavailable { .. }
            | Self::MutatingStoreUnavailable { .. }
            | Self::StoreOperation { .. } => DepgraphServiceErrorCategory::Store,
            Self::ProfilePlanSecurity { .. } | Self::Integrity => {
                DepgraphServiceErrorCategory::Integrity
            }
            Self::Internal => DepgraphServiceErrorCategory::Internal,
        }
    }

    pub fn store_operation(source: anyhow::Error) -> Self {
        Self::StoreOperation { source }
    }

    pub fn profile_plan(source: anyhow::Error) -> Self {
        Self::ProfilePlan { source }
    }

    pub fn profile_plan_security(source: anyhow::Error) -> Self {
        Self::ProfilePlanSecurity { source }
    }

    pub fn graph_query(source: anyhow::Error) -> Self {
        Self::GraphQuery { source }
    }

    #[must_use]
    pub const fn resource_limit(
        limit: DepgraphResourceLimit,
        maximum: u64,
        observed: Option<u64>,
    ) -> Self {
        Self::ResourceLimitExceeded {
            limit,
            maximum,
            observed,
        }
    }

    /// The selector resolution failure behind a graph query error, if any.
    #[must_use]
    pub fn selector_failure(&self) -> Option<crate::SelectorFailure> {
        match self {
            Self::GraphQuery { source } => crate::query::selector_failure(source),
            _ => None,
        }
    }

    pub fn project_execution(source: anyhow::Error) -> Self {
        Self::ProjectExecution { source }
    }
}

/// Service bounds that `DepgraphServiceError::ResourceLimitExceeded` names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepgraphResourceLimit {
    /// Edge visits of one graph traversal or of building the returned
    /// representative cycles, or the unresolved sites one page of an
    /// unresolved listing returns, set by the request's `max_traversal` (CLI
    /// `--max-traversal`).
    MaxTraversal,
    /// Snapshot edges dependency traversal inspects while building its
    /// adjacency, bounded by the fixed interactive traversal ceiling.
    AdjacencyEdgeInspection,
    /// Snapshot-wide preprocessing work items: selector resolution, path
    /// search adjacency, traversal postprocessing and its snapshot-wide
    /// evidence and profile scans, the snapshot-wide preflight, adjacency,
    /// and runtime context index of impact, the per-phase health analysis
    /// budget, hotspot analysis, and the snapshot indexing of cycle and
    /// unresolved listing.
    PreprocessingWorkItems,
    /// Unique nodes an impact traversal keeps, set by its `max_nodes`.
    ImpactNodes,
    /// Unique edges an impact traversal keeps, set by its `max_edges`.
    ImpactEdges,
    /// Dependency-path steps materialized for one impact response.
    ImpactPathSteps,
    /// Changed paths read from Git for a changed-set impact or audit.
    ChangedPaths,
    /// Findings in one health response or one analyzed range.
    HealthFindings,
    /// Evidence, remediation, suppression, or blocker entries of one finding.
    HealthFindingItems,
    /// Dependency manifests read by one health analysis.
    HealthManifests,
    /// Bytes of repository input files read by one request (manifests,
    /// policy configuration).
    InputBytes,
    /// Items in one snapshot diff or policy evaluation result.
    ArtifactItems,
    /// Work items of one snapshot diff, policy evaluation, or export selection.
    ArtifactWorkItems,
    /// Nodes of one graph export, set by its `max_nodes`.
    ExportNodes,
    /// Edges of one graph export, set by its `max_edges`.
    ExportEdges,
    /// Serialized bytes of one graph export.
    OutputBytes,
}

impl DepgraphResourceLimit {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxTraversal => "max_traversal",
            Self::AdjacencyEdgeInspection => "adjacency_edge_inspection",
            Self::PreprocessingWorkItems => "preprocessing_work_items",
            Self::ImpactNodes => "impact_nodes",
            Self::ImpactEdges => "impact_edges",
            Self::ImpactPathSteps => "impact_path_steps",
            Self::ChangedPaths => "changed_paths",
            Self::HealthFindings => "health_findings",
            Self::HealthFindingItems => "health_finding_items",
            Self::HealthManifests => "health_manifests",
            Self::InputBytes => "input_bytes",
            Self::ArtifactItems => "artifact_items",
            Self::ArtifactWorkItems => "artifact_work_items",
            Self::ExportNodes => "export_nodes",
            Self::ExportEdges => "export_edges",
            Self::OutputBytes => "output_bytes",
        }
    }

    /// Request argument that widens this bound, if one does.
    #[must_use]
    pub const fn argument(self) -> Option<&'static str> {
        match self {
            Self::MaxTraversal => Some("max_traversal"),
            Self::ImpactNodes | Self::ExportNodes => Some("max_nodes"),
            Self::ImpactEdges | Self::ExportEdges => Some("max_edges"),
            Self::AdjacencyEdgeInspection
            | Self::PreprocessingWorkItems
            | Self::ImpactPathSteps
            | Self::ChangedPaths
            | Self::HealthFindings
            | Self::HealthFindingItems
            | Self::HealthManifests
            | Self::InputBytes
            | Self::ArtifactItems
            | Self::ArtifactWorkItems
            | Self::OutputBytes => None,
        }
    }

    /// Largest value the widening argument accepts, when there is one.
    #[must_use]
    pub const fn argument_ceiling(self) -> Option<u64> {
        match self {
            Self::MaxTraversal | Self::ImpactNodes | Self::ImpactEdges => {
                Some(crate::query::MAX_INTERACTIVE_QUERY_TRAVERSAL as u64)
            }
            Self::ExportNodes => Some(crate::service_artifacts::MAX_GRAPH_EXPORT_NODES as u64),
            Self::ExportEdges => Some(crate::service_artifacts::MAX_GRAPH_EXPORT_EDGES as u64),
            _ => None,
        }
    }
}

impl fmt::Display for DepgraphResourceLimit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn observed_suffix(observed: Option<u64>) -> String {
    observed.map_or_else(String::new, |observed| format!(" (observed {observed})"))
}

impl From<DepgraphServiceConfigurationError> for DepgraphServiceError {
    fn from(reason: DepgraphServiceConfigurationError) -> Self {
        Self::InvalidConfiguration { reason }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DepgraphServiceConfigurationError {
    #[error("repository root is unavailable")]
    RootUnavailable {
        #[source]
        source: io::Error,
    },
    #[error("repository root is not a directory")]
    RootNotDirectory,
    #[error("store path must be absolute")]
    StorePathNotAbsolute,
    #[error("store path must not contain parent traversal")]
    StorePathContainsParentTraversal,
    #[error("store path is invalid")]
    StorePathInvalid,
    #[error("store path must not be a symbolic link")]
    StorePathIsSymlink,
    #[error("store path is not a regular file")]
    StorePathNotFile,
    #[error("an existing store path ancestor is not a directory")]
    StorePathAncestorNotDirectory,
    #[error("store path is unavailable")]
    StorePathUnavailable {
        #[source]
        source: io::Error,
    },
    #[error("capability {capability} is declared more than once")]
    DuplicateCapability { capability: DepgraphCapability },
    #[error("required capability {capability} is missing")]
    MissingCapability { capability: DepgraphCapability },
    #[error("capability {capability} requires {requires}")]
    MissingCapabilityDependency {
        capability: DepgraphCapability,
        requires: DepgraphCapability,
    },
    #[error("unsupported service limits version")]
    UnsupportedLimitsVersion { version: String },
    #[error("service limit {limit} must be greater than zero")]
    ZeroLimit { limit: DepgraphServiceLimit },
    #[error("default page items must not exceed maximum page items")]
    InvalidPageLimits,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foundational_error_categories_are_selected_by_variant() {
        for (error, category) in [
            (
                DepgraphServiceError::InvalidInput,
                DepgraphServiceErrorCategory::Input,
            ),
            (
                DepgraphServiceError::NotFound,
                DepgraphServiceErrorCategory::NotFound,
            ),
            (
                DepgraphServiceError::Conflict,
                DepgraphServiceErrorCategory::Conflict,
            ),
            (
                DepgraphServiceError::StoreWriterConflict,
                DepgraphServiceErrorCategory::Conflict,
            ),
            (
                DepgraphServiceError::ResourceExhausted,
                DepgraphServiceErrorCategory::Resource,
            ),
            (
                DepgraphServiceError::Cancelled,
                DepgraphServiceErrorCategory::Cancelled,
            ),
            (
                DepgraphServiceError::Integrity,
                DepgraphServiceErrorCategory::Integrity,
            ),
            (
                DepgraphServiceError::Internal,
                DepgraphServiceErrorCategory::Internal,
            ),
        ] {
            assert_eq!(error.category(), category);
        }
    }

    #[test]
    fn duplicate_capability_input_is_rejected_before_set_construction() {
        let error =
            DepgraphCapabilitySet::try_new([DepgraphCapability::Read, DepgraphCapability::Read])
                .unwrap_err();
        assert!(matches!(
            error,
            DepgraphServiceError::InvalidConfiguration {
                reason: DepgraphServiceConfigurationError::DuplicateCapability {
                    capability: DepgraphCapability::Read
                }
            }
        ));
    }
}
