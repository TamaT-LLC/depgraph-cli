//! Resolves every Cargo workspace of the scan root.
//!
//! Cargo workspaces are independent of each other: a `[workspace]` manifest,
//! an excluded package, and a package without a parent workspace each are a
//! root of their own, and one repository can hold any number of them.

use crate::{
    manifest::{
        ManifestDocument, Package, normalize_path, parse_packages_by_dir, select_static_documents,
        workspace_document_for_package, workspace_identity,
    },
    metadata::{LockIndex, apply_lock_versions, run_cargo_metadata},
    toolchain::RustToolchainCommands,
};
use anyhow::{Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub(crate) struct CargoWorkspace {
    /// The manifest at the root of the workspace.
    pub manifest_path: String,
    /// `cargo metadata` succeeded; otherwise the manifests were parsed.
    pub metadata_succeeded: bool,
    pub lock: LockIndex,
    /// The indices of its members and of their path dependencies, which can
    /// belong to other workspaces.
    pub packages: BTreeSet<usize>,
}

pub(crate) struct CargoWorkspaces {
    /// The primary workspace comes first.
    pub workspaces: Vec<CargoWorkspace>,
    pub packages: Vec<Package>,
    /// For each package, the workspace that has it as a member. A package that
    /// its workspace does not list has none.
    pub package_owners: Vec<Option<usize>>,
    /// For each package, the lockfile that its dependency versions come from.
    pub package_lock_paths: Vec<Option<String>>,
    /// The manifests that the workspaces use.
    pub documents: Vec<ManifestDocument>,
    /// The manifests of packages below a workspace that neither lists nor
    /// excludes them. Cargo refuses to build such a package.
    pub unlisted_documents: Vec<ManifestDocument>,
    /// Identifies the repository by its primary workspace alone, so that a
    /// workspace beside it does not change the IDs of the graph.
    pub repository_identity: String,
}

struct ResolvedWorkspace {
    metadata_succeeded: bool,
    packages: Vec<Package>,
    documents: Vec<ManifestDocument>,
    lock: LockIndex,
}

struct ResolvedPackage {
    package: Package,
    owner: Option<usize>,
    /// The workspaces that use the package, the owner included.
    users: Vec<usize>,
}

/// Reads every Cargo workspace of the scan root, each through its root
/// manifest. `has_failed_ancestor` tells whether a manifest above the given one
/// could not be read.
pub(crate) fn resolve_cargo_workspaces(
    root: &Path,
    documents: &[ManifestDocument],
    toolchain: Option<&RustToolchainCommands>,
    has_failed_ancestor: impl Fn(&ManifestDocument) -> bool,
) -> CargoWorkspaces {
    let static_packages = parse_packages_by_dir(documents);
    let root_paths: BTreeMap<_, _> = documents
        .iter()
        .map(|document| {
            let workspace_root = workspace_root_of(document, documents);
            (document.rel_path.as_str(), workspace_root.rel_path.as_str())
        })
        .collect();
    let mut workspaces = Vec::new();
    let mut repository_identity = None;
    let mut used_documents = BTreeMap::new();
    let mut resolved_packages: BTreeMap<String, ResolvedPackage> = BTreeMap::new();
    for (index, workspace_root) in workspace_roots(documents).into_iter().enumerate() {
        let from_metadata = (!has_failed_ancestor(workspace_root))
            .then(|| {
                resolve_with_cargo(root, workspace_root, documents, &static_packages, toolchain)
                    .ok()
            })
            .flatten();
        let workspace = from_metadata.unwrap_or_else(|| {
            resolve_from_manifests(root, workspace_root, documents, &static_packages)
        });
        repository_identity
            .get_or_insert_with(|| workspace_identity(&workspace.packages, &workspace.documents));
        for document in workspace.documents {
            used_documents.insert(document.rel_path.clone(), document);
        }
        for package in workspace.packages {
            let is_owner =
                root_paths[package.manifest_path.as_str()] == workspace_root.rel_path.as_str();
            let resolved = resolved_packages
                .entry(package.rel_dir.clone())
                .or_insert_with(|| ResolvedPackage {
                    package: package.clone(),
                    owner: None,
                    users: Vec::new(),
                });
            resolved.users.push(index);
            if is_owner {
                // Another workspace may have read the package only as a path
                // dependency. Its own workspace knows all of its targets.
                resolved.package = package;
                resolved.owner = Some(index);
            }
        }
        workspaces.push(CargoWorkspace {
            manifest_path: workspace_root.rel_path.clone(),
            metadata_succeeded: workspace.metadata_succeeded,
            lock: workspace.lock,
            packages: BTreeSet::new(),
        });
    }

    let mut packages = Vec::new();
    let mut package_owners = Vec::new();
    let mut package_lock_paths = Vec::new();
    for (index, mut resolved) in resolved_packages.into_values().enumerate() {
        for user in &resolved.users {
            workspaces[*user].packages.insert(index);
        }
        // A package without a lockfile of its own is built with that of the
        // workspace that depends on it.
        let lock = resolved
            .owner
            .iter()
            .chain(&resolved.users)
            .map(|user| &workspaces[*user].lock)
            .find(|lock| lock.path.is_some());
        if let Some(lock) = lock {
            apply_lock_versions(std::slice::from_mut(&mut resolved.package), lock);
        }
        package_lock_paths.push(lock.and_then(|lock| lock.path.clone()));
        package_owners.push(resolved.owner);
        packages.push(resolved.package);
    }
    CargoWorkspaces {
        workspaces,
        packages,
        package_owners,
        package_lock_paths,
        unlisted_documents: documents
            .iter()
            .filter(|document| !used_documents.contains_key(&document.rel_path))
            .cloned()
            .collect(),
        documents: used_documents.into_values().collect(),
        repository_identity: repository_identity.unwrap_or_else(|| workspace_identity(&[], &[])),
    }
}

/// The root manifest of each workspace. The primary one, which is that of the
/// root `Cargo.toml` or else of the first manifest, comes first.
fn workspace_roots(documents: &[ManifestDocument]) -> Vec<&ManifestDocument> {
    let primary = documents
        .iter()
        .find(|document| document.rel_path == "Cargo.toml");
    let mut seen = BTreeSet::new();
    primary
        .into_iter()
        .chain(documents)
        .map(|document| workspace_root_of(document, documents))
        .filter(|workspace_root| seen.insert(workspace_root.rel_path.as_str()))
        .collect()
}

fn workspace_root_of<'a>(
    document: &'a ManifestDocument,
    documents: &'a [ManifestDocument],
) -> &'a ManifestDocument {
    workspace_document_for_package(document, documents).unwrap_or(document)
}

fn resolve_with_cargo(
    root: &Path,
    workspace_root: &ManifestDocument,
    documents: &[ManifestDocument],
    static_packages: &BTreeMap<PathBuf, Package>,
    toolchain: Option<&RustToolchainCommands>,
) -> Result<ResolvedWorkspace> {
    let (metadata, lock) =
        run_cargo_metadata(root, &workspace_root.abs_path, documents, toolchain)?;
    if !normalize_path(metadata.workspace_root()).starts_with(root) {
        bail!("cargo metadata workspace root is outside the scan root");
    }
    let (packages, documents) = metadata.into_packages(root, &lock, documents, static_packages)?;
    Ok(ResolvedWorkspace {
        metadata_succeeded: true,
        packages,
        documents,
        lock,
    })
}

fn resolve_from_manifests(
    root: &Path,
    workspace_root: &ManifestDocument,
    documents: &[ManifestDocument],
    static_packages: &BTreeMap<PathBuf, Package>,
) -> ResolvedWorkspace {
    let selected = select_static_documents(workspace_root, documents);
    ResolvedWorkspace {
        metadata_succeeded: false,
        packages: selected
            .iter()
            .filter_map(|document| static_packages.get(&normalize_path(&document.dir)))
            .cloned()
            .collect(),
        documents: selected,
        lock: LockIndex::read(root, &workspace_root.dir),
    }
}
