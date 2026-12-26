//! Resolves every Cargo workspace of the scan root.
//!
//! Cargo workspaces are independent of each other: a `[workspace]` manifest,
//! an excluded package, and a package without a parent workspace each are a
//! root of their own, and one repository can hold any number of them.

use crate::{
    manifest::{
        ManifestDocument, Package, normalize_path, parse_packages_by_dir, patched_package_dirs,
        select_static_documents, workspace_identity, workspace_root_of,
    },
    metadata::{LockFailure, LockIndex, apply_lock_versions, run_cargo_metadata},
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
    pub lock_path: Option<String>,
    pub lock_failure: Option<LockFailure>,
    /// The indices of its members and of their path dependencies, which can
    /// belong to other workspaces.
    pub packages: BTreeSet<usize>,
}

pub(crate) struct CargoWorkspaces {
    /// The primary workspace comes first.
    pub workspaces: Vec<CargoWorkspace>,
    pub packages: Vec<Package>,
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
    /// As read by the workspace that has the package as a member, or else by
    /// the first one that uses it.
    package: Package,
    /// The workspaces that use the package, its own included.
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
    let roots_by_manifest: BTreeMap<_, _> = documents
        .iter()
        .map(|document| {
            let workspace_root = workspace_root_of(document, documents);
            (document.rel_path.as_str(), workspace_root)
        })
        .collect();
    let mut workspaces = Vec::new();
    let mut locks = Vec::new();
    let mut repository_identity = None;
    let mut used_documents = BTreeMap::new();
    let mut resolved_packages: BTreeMap<String, ResolvedPackage> = BTreeMap::new();
    for (index, workspace_root) in workspace_roots(&roots_by_manifest, documents)
        .into_iter()
        .enumerate()
    {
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
        for mut package in workspace.packages {
            // Cargo has a package in one workspace at most.
            package.workspace_member &= roots_by_manifest[package.manifest_path.as_str()].rel_path
                == workspace_root.rel_path;
            package.workspace_index = index;
            let resolved = resolved_packages
                .entry(package.rel_dir.clone())
                .or_insert_with(|| ResolvedPackage {
                    package: package.clone(),
                    users: Vec::new(),
                });
            resolved.users.push(index);
            if package.workspace_member {
                resolved.package = package;
            }
        }
        workspaces.push(CargoWorkspace {
            manifest_path: workspace_root.rel_path.clone(),
            metadata_succeeded: workspace.metadata_succeeded,
            lock_path: workspace.lock.path.clone(),
            lock_failure: workspace.lock.failure.clone(),
            packages: BTreeSet::new(),
        });
        locks.push(workspace.lock);
    }

    let mut packages = Vec::new();
    let mut package_lock_paths = Vec::new();
    for (index, ResolvedPackage { mut package, users }) in
        resolved_packages.into_values().enumerate()
    {
        for user in &users {
            workspaces[*user].packages.insert(index);
        }
        // A package without a lockfile of its own is built with that of the
        // workspace that depends on it.
        let lock = std::iter::once(&package.workspace_index)
            .chain(&users)
            .map(|user| &locks[*user])
            .find(|lock| lock.path.is_some());
        if let Some(lock) = lock {
            apply_lock_versions(&mut package, lock);
        }
        package_lock_paths.push(lock.and_then(|lock| lock.path.clone()));
        packages.push(package);
    }
    CargoWorkspaces {
        workspaces,
        packages,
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
fn workspace_roots<'a>(
    roots_by_manifest: &BTreeMap<&str, &'a ManifestDocument>,
    documents: &[ManifestDocument],
) -> Vec<&'a ManifestDocument> {
    let mut seen = BTreeSet::new();
    std::iter::once("Cargo.toml")
        .chain(documents.iter().map(|document| document.rel_path.as_str()))
        .filter_map(|manifest_path| roots_by_manifest.get(manifest_path).copied())
        .filter(|workspace_root| seen.insert(workspace_root.rel_path.as_str()))
        .collect()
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
    let (packages, documents) = metadata.into_packages(root, documents, static_packages)?;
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
    let selected = select_static_documents(
        workspace_root,
        documents,
        &patched_package_dirs(workspace_root),
    );
    let member_paths: BTreeSet<_> =
        select_static_documents(workspace_root, documents, &BTreeSet::new())
            .into_iter()
            .map(|document| document.rel_path)
            .collect();
    ResolvedWorkspace {
        metadata_succeeded: false,
        packages: selected
            .iter()
            .filter_map(|document| static_packages.get(&normalize_path(&document.dir)))
            .map(|package| Package {
                workspace_member: member_paths.contains(&package.manifest_path),
                ..package.clone()
            })
            .collect(),
        documents: selected,
        lock: LockIndex::read(root, &workspace_root.dir),
    }
}
