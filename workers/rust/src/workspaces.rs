//! Resolves every Cargo workspace of the scan root.
//!
//! Cargo workspaces are independent of each other: a `[workspace]` manifest,
//! an excluded package, and a package without a parent workspace each are a
//! root of their own, and one repository can hold any number of them.

use crate::{
    manifest::{
        ManifestDocument, Package, normalize_path, parse_packages_by_dir, patched_package_dirs,
        select_static_documents, workspace_document_resolver, workspace_identity,
        workspace_root_of,
    },
    metadata::{LockFailure, LockIndex, apply_lock_versions, run_cargo_metadata},
    toolchain::RustToolchainCommands,
};
use anyhow::{Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// The position of the primary workspace in `CargoWorkspaces::workspaces`.
pub(crate) const PRIMARY_WORKSPACE_INDEX: usize = 0;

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
    /// The manifests that `cargo vendor` wrote. They are copies of registry
    /// packages, so they are left out like the packages of the registry.
    pub vendored_documents: Vec<ManifestDocument>,
    /// Identifies the repository by its primary workspace alone, so that a
    /// workspace beside it does not change the IDs of the graph.
    pub repository_identity: String,
    /// The packages of the primary workspace, whose features identify the
    /// profile for the same reason.
    pub profile_packages: Vec<usize>,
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
    let mut profile_package_dirs = BTreeSet::new();
    let mut used_documents = BTreeMap::new();
    let mut resolved_packages: BTreeMap<String, ResolvedPackage> = BTreeMap::new();
    let shared_manifests = shared_manifests(&roots_by_manifest, &static_packages);
    let (roots, dependency_roots) =
        workspace_roots(&roots_by_manifest, documents, &shared_manifests);
    let root_paths: BTreeSet<_> = roots
        .iter()
        .map(|workspace_root| workspace_root.rel_path.as_str())
        .collect();
    // A dependency is only a root when no workspace turns out to use it, as in
    // a cycle of dependencies.
    for workspace_root in roots.into_iter().chain(dependency_roots) {
        let root_path = workspace_root.rel_path.as_str();
        if !root_paths.contains(root_path) && used_documents.contains_key(root_path) {
            continue;
        }
        let index = workspaces.len();
        // Cargo does not look above a manifest that has a `[workspace]`.
        let has_failed_ancestor =
            workspace_root.value.get("workspace").is_none() && has_failed_ancestor(workspace_root);
        let from_metadata = (!has_failed_ancestor)
            .then(|| {
                resolve_with_cargo(root, workspace_root, documents, &static_packages, toolchain)
                    .ok()
            })
            .flatten();
        let mut workspace = from_metadata.unwrap_or_else(|| {
            let lock = if has_failed_ancestor {
                // The manifest beside that lockfile may be the unreadable one.
                LockIndex::read_nearest(root, &workspace_root.dir)
            } else {
                LockIndex::read(root, &workspace_root.dir)
            };
            resolve_from_manifests(workspace_root, documents, &static_packages, lock)
        });
        if index == PRIMARY_WORKSPACE_INDEX {
            repository_identity = Some(workspace_identity(
                &workspace.packages,
                &workspace.documents,
            ));
            profile_package_dirs.extend(
                workspace
                    .packages
                    .iter()
                    .map(|package| package.rel_dir.clone()),
            );
        }
        add_dependency_packages(&mut workspace, workspace_root, documents, &static_packages);
        for document in workspace.documents {
            used_documents.insert(document.rel_path.clone(), document);
        }
        for mut package in workspace.packages {
            // Cargo has a package in one workspace at most, its own first.
            let own_root = roots_by_manifest[package.manifest_path.as_str()];
            package.workspace_member &= own_root.rel_path == workspace_root.rel_path
                || !root_paths.contains(own_root.rel_path.as_str());
            package.workspace_index = index;
            package.is_shared = shared_manifests.contains(package.manifest_path.as_str());
            let resolved = resolved_packages
                .entry(package.rel_dir.clone())
                .or_insert_with(|| ResolvedPackage {
                    package: package.clone(),
                    users: Vec::new(),
                });
            resolved.users.push(index);
            if package.workspace_member && !resolved.package.workspace_member {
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
    let mut profile_packages = Vec::new();
    for (index, ResolvedPackage { mut package, users }) in
        resolved_packages.into_values().enumerate()
    {
        for user in &users {
            workspaces[*user].packages.insert(index);
        }
        let is_in_profile = profile_package_dirs.contains(&package.rel_dir);
        let lock = if is_in_profile {
            // The lockfile of another workspace must not change the IDs of what
            // the primary one depends on.
            locks.first()
        } else {
            // A package without a lockfile of its own is built with that of the
            // workspace that depends on it.
            std::iter::once(&package.workspace_index)
                .chain(&users)
                .map(|user| &locks[*user])
                .find(|lock| lock.is_present())
        };
        if let Some(lock) = lock {
            apply_lock_versions(&mut package, lock);
        }
        package_lock_paths.push(lock.and_then(|lock| lock.path.clone()));
        if is_in_profile {
            profile_packages.push(index);
        } else {
            package.module_package_name = format!("{}#{}", package.name, package.rel_dir);
        }
        packages.push(package);
    }
    let (vendored_documents, unlisted_documents) = documents
        .iter()
        .filter(|document| !used_documents.contains_key(&document.rel_path))
        .cloned()
        .partition(is_vendored);
    CargoWorkspaces {
        workspaces,
        packages,
        profile_packages,
        package_lock_paths,
        unlisted_documents,
        vendored_documents,
        documents: used_documents.into_values().collect(),
        repository_identity: repository_identity.unwrap_or_else(|| workspace_identity(&[], &[])),
    }
}

/// The manifests of packages without a `[workspace]` that another package
/// depends on by path. Their dependents build them. A dependent below the
/// package, such as `fuzz`, does not count.
fn shared_manifests<'a>(
    roots_by_manifest: &BTreeMap<&str, &'a ManifestDocument>,
    static_packages: &BTreeMap<PathBuf, Package>,
) -> BTreeSet<&'a str> {
    let mut dependency_dirs = BTreeSet::new();
    for (package_dir, package) in static_packages {
        dependency_dirs.extend(
            package
                .path_dependency_dirs()
                .filter(|dependency_dir| !package_dir.starts_with(dependency_dir)),
        );
    }
    roots_by_manifest
        .values()
        .filter(|workspace_root| {
            workspace_root.value.get("workspace").is_none()
                && dependency_dirs.contains(&normalize_path(&workspace_root.dir))
        })
        .map(|workspace_root| workspace_root.rel_path.as_str())
        .collect()
}

/// The root manifest of each workspace, with those of shared packages apart.
/// The primary one, which is that of the root `Cargo.toml` or else of the first
/// manifest, comes first even when it is shared. Vendored copies are left out,
/// unless the scan root is one itself.
fn workspace_roots<'a>(
    roots_by_manifest: &BTreeMap<&str, &'a ManifestDocument>,
    documents: &[ManifestDocument],
    shared_manifests: &BTreeSet<&str>,
) -> (Vec<&'a ManifestDocument>, Vec<&'a ManifestDocument>) {
    let mut seen = BTreeSet::new();
    let mut roots = std::iter::once("Cargo.toml")
        .chain(documents.iter().map(|document| document.rel_path.as_str()))
        .filter_map(|manifest_path| roots_by_manifest.get(manifest_path).copied())
        .filter(|workspace_root| seen.insert(workspace_root.rel_path.as_str()))
        .filter(|workspace_root| {
            workspace_root.rel_path == "Cargo.toml" || !is_vendored(workspace_root)
        });
    let primary = roots.next();
    let (dependency_roots, mut other_roots): (Vec<_>, Vec<_>) = roots
        .partition(|workspace_root| shared_manifests.contains(workspace_root.rel_path.as_str()));
    other_roots.splice(0..0, primary);
    (other_roots, dependency_roots)
}

fn is_vendored(document: &ManifestDocument) -> bool {
    document.dir.join(".cargo-checksum.json").is_file()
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
    workspace_root: &ManifestDocument,
    documents: &[ManifestDocument],
    static_packages: &BTreeMap<PathBuf, Package>,
    lock: LockIndex,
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
        lock,
    }
}

/// Adds the path dependencies outside the workspace and the local packages that
/// replace a registry dependency. Cargo builds them, but not as members.
fn add_dependency_packages(
    workspace: &mut ResolvedWorkspace,
    workspace_root: &ManifestDocument,
    documents: &[ManifestDocument],
    static_packages: &BTreeMap<PathBuf, Package>,
) {
    let resolver = workspace_document_resolver(workspace_root);
    let mut pending: Vec<_> = workspace
        .packages
        .iter()
        .flat_map(Package::path_dependency_dirs)
        .chain(patched_package_dirs(workspace_root))
        .collect();
    let mut known_dirs: BTreeSet<_> = workspace
        .packages
        .iter()
        .map(|package| normalize_path(&package.dir))
        .collect();
    while let Some(dir) = pending.pop() {
        if !known_dirs.insert(dir.clone()) {
            continue;
        }
        let Some(package) = static_packages.get(&dir) else {
            continue;
        };
        pending.extend(package.path_dependency_dirs());
        workspace.documents.extend(
            documents
                .iter()
                .find(|document| document.rel_path == package.manifest_path)
                .cloned(),
        );
        workspace.packages.push(Package {
            workspace_member: false,
            feature_resolver: resolver.unwrap_or(package.feature_resolver),
            ..package.clone()
        });
    }
}
