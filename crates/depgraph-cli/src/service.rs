use anyhow::{Context, Result};
use depgraph_core::service::{
    DepgraphCapability, DepgraphCapabilitySet, DepgraphService, DepgraphServiceConfig,
    DepgraphServiceError, DepgraphServiceLimits, RepositoryRelativePath, ServiceSnapshotSelector,
    SnapshotLocator, SnapshotReadRequest,
};
use depgraph_core::{CancellationToken, default_store_path};
use std::path::{Path, PathBuf};

pub(crate) fn canonical_directory(path: PathBuf) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .with_context(|| format!("{} does not exist", path.display()))?;
    if !path.is_dir() {
        anyhow::bail!("{} is not a directory", path.display());
    }
    Ok(path)
}

pub(crate) fn normalize_cli_repository_file(
    requested_root: &Path,
    canonical_root: &Path,
    supplied: &Path,
) -> std::result::Result<RepositoryRelativePath, DepgraphServiceError> {
    let candidate = if supplied.is_absolute() {
        supplied.to_path_buf()
    } else {
        requested_root.join(supplied)
    };
    let relative = candidate
        .strip_prefix(requested_root)
        .or_else(|_| candidate.strip_prefix(canonical_root))
        .map_err(|_| unsafe_profiles_file("path is outside repository"))?;
    let mut normalized = Vec::new();
    for component in relative.components() {
        let std::path::Component::Normal(component) = component else {
            return Err(unsafe_profiles_file("path is not repository-relative"));
        };
        normalized.push(
            component
                .to_str()
                .ok_or_else(|| unsafe_profiles_file("path is not valid UTF-8"))?,
        );
    }
    RepositoryRelativePath::parse(normalized.join("/"))
        .map_err(|_| unsafe_profiles_file("path is not repository-relative"))
}

pub(crate) fn repository_relative_cli_input(
    supplied: &Path,
) -> std::result::Result<RepositoryRelativePath, DepgraphServiceError> {
    let supplied = supplied
        .to_str()
        .ok_or(DepgraphServiceError::InvalidInput)?;
    RepositoryRelativePath::parse(supplied)
}

pub(crate) fn normalize_cli_repository_output(
    _canonical_root: &Path,
    supplied: &Path,
) -> std::result::Result<RepositoryRelativePath, DepgraphServiceError> {
    repository_relative_cli_input(supplied)
}

pub(crate) fn cli_snapshot_selector(scan_id: Option<String>) -> ServiceSnapshotSelector {
    scan_id.map_or_else(ServiceSnapshotSelector::current, |id| {
        match id.strip_prefix("attempt:") {
            Some(attempt) => {
                ServiceSnapshotSelector::Locator(SnapshotLocator::Attempt(attempt.to_owned()))
            }
            None => ServiceSnapshotSelector::ScanId(id),
        }
    })
}

fn unsafe_profiles_file(reason: &'static str) -> DepgraphServiceError {
    DepgraphServiceError::profile_plan_security(anyhow::anyhow!(
        "unsafe explicit profiles file: {reason}"
    ))
}

pub(crate) fn store_path(explicit: Option<PathBuf>, root: &std::path::Path) -> Result<PathBuf> {
    explicit.map(Ok).unwrap_or_else(|| default_store_path(root))
}

/// cwd を root とする照会で使う Store。`--store` で明示された専用 Store は、
/// スキャンした root の外からも照会できる。
pub(crate) struct InvocationStore {
    path: PathBuf,
    explicit: bool,
}

impl InvocationStore {
    pub(crate) fn select(explicit_store: Option<PathBuf>, root: &Path) -> Result<Self> {
        Ok(Self {
            explicit: explicit_store.is_some(),
            path: store_path(explicit_store, root)?,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn read_service(&self, root: &Path) -> Result<DepgraphService> {
        self.service(root, DepgraphCapabilitySet::read_only())
    }

    pub(crate) fn store_write_service(&self, root: &Path) -> Result<DepgraphService> {
        self.service(root, store_write_capabilities()?)
    }

    pub(crate) fn repository_write_service(&self, root: &Path) -> Result<DepgraphService> {
        self.service(root, repository_write_capabilities()?)
    }

    fn service(&self, root: &Path, capabilities: DepgraphCapabilitySet) -> Result<DepgraphService> {
        let config = service_config(root, &self.path, capabilities)?;
        Ok(DepgraphService::new(if self.explicit {
            config.with_dedicated_store_reads()
        } else {
            config
        }))
    }
}

pub(crate) fn graph_snapshot_request(
    explicit_store: Option<PathBuf>,
    requested_scan_id: Option<&str>,
) -> Result<(DepgraphService, SnapshotReadRequest)> {
    snapshot_request(explicit_store, requested_scan_id, false)
}

pub(crate) fn health_snapshot_request(
    explicit_store: Option<PathBuf>,
    requested_scan_id: Option<&str>,
) -> Result<(DepgraphService, SnapshotReadRequest)> {
    snapshot_request(explicit_store, requested_scan_id, true)
}

fn snapshot_request(
    explicit_store: Option<PathBuf>,
    requested_scan_id: Option<&str>,
    bind_repository_root: bool,
) -> Result<(DepgraphService, SnapshotReadRequest)> {
    let invocation_root = canonical_directory(std::env::current_dir()?)?;
    let store = InvocationStore::select(explicit_store, &invocation_root)?;
    // Resolve the snapshot before constructing the service used by the query.
    // A caller may intentionally point --store at a repository other than the
    // current working directory; health analyzers must read manifests, policy,
    // and Git state from the repository recorded by that snapshot.
    let bootstrap_service = store.read_service(&invocation_root)?;
    let cancellation = CancellationToken::new();
    let mut request = match requested_scan_id {
        Some(selector) if selector.starts_with("attempt:") => bootstrap_service
            .start_snapshot_request_at_cancellable(
                &SnapshotLocator::parse(selector)?,
                &cancellation,
            )?,
        Some(scan_id) => {
            bootstrap_service.start_snapshot_request_for_scan(scan_id, &cancellation)?
        }
        None => bootstrap_service
            .start_snapshot_request_at_cancellable(&SnapshotLocator::Current, &cancellation)?,
    };

    if !bind_repository_root {
        return Ok((bootstrap_service, request));
    }
    let scan_id = request.scan_id().to_owned();
    let snapshot_scan = request
        .store()
        .scan(&scan_id)?
        .with_context(|| format!("scan {scan_id} was not found in the selected store"))?;
    let repository_root = canonical_directory(PathBuf::from(snapshot_scan.root))?;
    let service = snapshot_read_service(&repository_root, store.path())?;
    Ok((service, request))
}

fn service_config(
    root: &Path,
    store_path: &Path,
    capabilities: DepgraphCapabilitySet,
) -> Result<DepgraphServiceConfig> {
    let store_path = std::path::absolute(store_path).context("store path is unavailable")?;
    Ok(DepgraphServiceConfig::new(
        root,
        &store_path,
        capabilities,
        DepgraphServiceLimits::default(),
    )?)
}

fn store_write_capabilities() -> Result<DepgraphCapabilitySet> {
    Ok(DepgraphCapabilitySet::try_new([
        DepgraphCapability::Read,
        DepgraphCapability::StoreWrite,
    ])?)
}

fn repository_write_capabilities() -> Result<DepgraphCapabilitySet> {
    Ok(DepgraphCapabilitySet::try_new([
        DepgraphCapability::Read,
        DepgraphCapability::RepositoryWrite,
    ])?)
}

pub(crate) fn snapshot_read_service(root: &Path, store_path: &Path) -> Result<DepgraphService> {
    let config = service_config(root, store_path, DepgraphCapabilitySet::read_only())?;
    Ok(DepgraphService::new(config))
}

pub(crate) fn store_write_service(root: &Path, store_path: &Path) -> Result<DepgraphService> {
    let config = service_config(root, store_path, store_write_capabilities()?)?;
    Ok(DepgraphService::new(config))
}

pub(crate) fn daemon_control_service(root: &Path, store_path: &Path) -> Result<DepgraphService> {
    let capabilities = DepgraphCapabilitySet::try_new([
        DepgraphCapability::Read,
        DepgraphCapability::StoreWrite,
        DepgraphCapability::DaemonControl,
    ])?;
    let config = service_config(root, store_path, capabilities)?;
    Ok(DepgraphService::new(config))
}

pub(crate) fn repository_write_service(root: &Path, store_path: &Path) -> Result<DepgraphService> {
    let config = service_config(root, store_path, repository_write_capabilities()?)?;
    Ok(DepgraphService::new(config))
}

pub(crate) fn project_exec_service(root: &Path, store_path: &Path) -> Result<DepgraphService> {
    let capabilities = DepgraphCapabilitySet::try_new([
        DepgraphCapability::Read,
        DepgraphCapability::StoreWrite,
        DepgraphCapability::ProjectExec,
    ])?;
    // `resolve --build` は、スキャン済みモノレポの配下のパッケージも対象にできる。
    let config = service_config(root, store_path, capabilities)?.with_enclosing_build_base();
    Ok(DepgraphService::new(config))
}
