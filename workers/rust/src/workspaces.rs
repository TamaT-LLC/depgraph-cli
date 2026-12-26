//! Resolves every Cargo workspace of the scan root.
//!
//! Cargo workspaces are independent of each other: a `[workspace]` manifest,
//! an excluded package, and a package without a parent workspace each are a
//! root of their own, and one repository can hold any number of them.

use crate::{
    cargo_mirror::DocumentIndex,
    manifest::{
        ManifestDocument, Package, WorkspaceBuildSettings, non_member_packages, normalize_path,
        parse_packages_by_dir, patched_package_dirs, select_static_documents,
        workspace_build_settings, workspace_identity, workspace_root_of,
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
    /// How the workspace builds its packages, whichever others use them too.
    pub build_settings: WorkspaceBuildSettings,
}

pub(crate) struct CargoWorkspaces {
    /// The primary workspace comes first.
    pub workspaces: Vec<CargoWorkspace>,
    pub packages: Vec<Package>,
    /// The lockfiles that were read, by path, with the reason when one is not
    /// usable.
    pub lockfiles: BTreeMap<String, Option<LockFailure>>,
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
}

struct ResolvedWorkspace {
    metadata_succeeded: bool,
    packages: Vec<Package>,
    documents: Vec<ManifestDocument>,
    lock: LockIndex,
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
    let mut workspaces: Vec<CargoWorkspace> = Vec::new();
    let mut locks = Vec::new();
    let mut lockfiles = BTreeMap::new();
    let mut repository_identity = None;
    let mut primary_package_dirs = BTreeSet::new();
    let document_index = DocumentIndex::build(root, documents);
    let mut used_documents = BTreeMap::new();
    let mut resolved_packages: BTreeMap<String, Package> = BTreeMap::new();
    let shared_manifests = shared_manifests(&roots_by_manifest, &static_packages);
    let (roots, dependency_roots) =
        workspace_roots(&roots_by_manifest, documents, &shared_manifests);
    let root_paths: BTreeSet<_> = roots
        .iter()
        .map(|workspace_root| workspace_root.rel_path.as_str())
        .collect();
    // A dependency is only a root when no workspace turns out to use it, as in
    // a cycle of dependencies, or when Cargo cannot read those that do.
    for workspace_root in roots.into_iter().chain(dependency_roots) {
        let root_path = workspace_root.rel_path.as_str();
        let has_user = resolved_packages
            .get(&workspace_root.rel_dir)
            .is_some_and(|package| {
                let mut users = package.user_workspaces.iter();
                users.any(|user: &usize| workspaces[*user].metadata_succeeded)
            });
        if shared_manifests.contains(root_path) && has_user {
            continue;
        }
        let index = workspaces.len();
        let build_settings = workspace_build_settings(workspace_root);
        let mut workspace = resolve_workspace(
            root,
            workspace_root,
            documents,
            document_index.as_ref().ok(),
            &static_packages,
            toolchain,
            &has_failed_ancestor,
        );
        if repository_identity.is_none() {
            repository_identity = Some(workspace_identity(
                &workspace.packages,
                &workspace.documents,
            ));
            primary_package_dirs.extend(
                workspace
                    .packages
                    .iter()
                    .map(|package| package.rel_dir.clone()),
            );
        }
        let patched_packages = add_dependency_packages(
            &mut workspace,
            workspace_root,
            &build_settings,
            documents,
            &static_packages,
        );
        for document in workspace.documents {
            used_documents.insert(document.rel_path.clone(), document);
        }
        let packages = workspace
            .packages
            .into_iter()
            .map(|package| (package, false));
        let patched_packages = patched_packages.into_iter().map(|package| (package, true));
        for (mut package, is_patched_in) in packages.chain(patched_packages) {
            // Without metadata, a package can seem to be in several workspaces.
            // Cargo has it in one at most, its own first.
            let own_root = roots_by_manifest[package.manifest_path.as_str()];
            package.workspace_member &= workspace.metadata_succeeded
                || own_root.rel_path == workspace_root.rel_path
                || !root_paths.contains(own_root.rel_path.as_str());
            package.workspace_index = index;
            let resolved = resolved_packages
                .entry(package.rel_dir.clone())
                .or_insert_with(|| package.clone());
            if !is_patched_in {
                if resolved.user_workspaces.is_empty() {
                    // It may have been read with the settings of a workspace
                    // that only patches it in.
                    *resolved = package.clone();
                }
                resolved.user_workspaces.push(index);
            }
            if !package.workspace_member || resolved.workspace_member {
                continue;
            }
            if primary_package_dirs.contains(&package.rel_dir) {
                // `cargo metadata` names some targets and requirements in
                // another way than the manifest, which would change the IDs of
                // what the primary workspace builds.
                *resolved = Package {
                    workspace_member: true,
                    workspace_index: index,
                    ..resolved.built_with(&build_settings)
                };
            } else {
                package.user_workspaces = std::mem::take(&mut resolved.user_workspaces);
                *resolved = package;
            }
        }
        workspaces.push(CargoWorkspace {
            manifest_path: workspace_root.rel_path.clone(),
            metadata_succeeded: workspace.metadata_succeeded,
            build_settings,
        });
        record_lockfile(&mut lockfiles, &workspace.lock);
        locks.push(workspace.lock);
    }

    let mut packages = Vec::new();
    let mut package_lock_paths = Vec::new();
    for mut package in resolved_packages.into_values() {
        package.is_in_primary_workspace = primary_package_dirs.contains(&package.rel_dir);
        package.is_shared = if package.is_in_primary_workspace {
            shared_manifests.contains(package.manifest_path.as_str())
                && package.manifest_path == workspaces[PRIMARY_WORKSPACE_INDEX].manifest_path
        } else {
            !package.workspace_member || shared_manifests.contains(package.manifest_path.as_str())
        };
        // Only the non-members that the primary workspace builds stay plain
        // dependencies, as they have always been read.
        package.is_analysis_root = package.workspace_member || !package.is_in_primary_workspace;
        let lock_path = if let Some((lock, is_borrowed)) = lock_of_users(&package, &locks) {
            apply_lock_versions(&mut package, lock, is_borrowed);
            lock.path.clone()
        } else if package.is_shared {
            let lock = LockIndex::read(root, &package.dir);
            record_lockfile(&mut lockfiles, &lock);
            apply_lock_versions(&mut package, &lock, false);
            lock.path
        } else {
            None
        };
        package_lock_paths.push(lock_path);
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
        lockfiles,
        package_lock_paths,
        unlisted_documents,
        vendored_documents,
        documents: used_documents.into_values().collect(),
        repository_identity: repository_identity.unwrap_or_else(|| workspace_identity(&[], &[])),
    }
}

fn record_lockfile(lockfiles: &mut BTreeMap<String, Option<LockFailure>>, lock: &LockIndex) {
    let failure = lock.failure.as_ref();
    let path = failure.map(|failure| &failure.path).or(lock.path.as_ref());
    if let Some(path) = path {
        lockfiles.insert(path.clone(), failure.cloned());
    }
}

/// The lockfile of the workspaces that build a package, and whether it is that
/// of a dependent.
fn lock_of_users<'a>(package: &Package, locks: &'a [LockIndex]) -> Option<(&'a LockIndex, bool)> {
    if package.is_in_primary_workspace {
        return locks.first().map(|lock| (lock, false));
    }
    // A package without a lockfile of its own is built with that of the
    // workspace that depends on it.
    std::iter::once(&package.workspace_index)
        .chain(&package.user_workspaces)
        .map(|user| {
            let is_borrowed = package.is_shared || *user != package.workspace_index;
            (&locks[*user], is_borrowed)
        })
        .find(|(lock, _)| lock.is_present())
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
/// unless there is nothing else or the scan root is one itself.
fn workspace_roots<'a>(
    roots_by_manifest: &BTreeMap<&str, &'a ManifestDocument>,
    documents: &[ManifestDocument],
    shared_manifests: &BTreeSet<&str>,
) -> (Vec<&'a ManifestDocument>, Vec<&'a ManifestDocument>) {
    let has_own_package = documents.iter().any(|document| !is_vendored(document));
    let mut seen = BTreeSet::new();
    let mut roots = std::iter::once("Cargo.toml")
        .chain(documents.iter().map(|document| document.rel_path.as_str()))
        .filter_map(|manifest_path| roots_by_manifest.get(manifest_path).copied())
        .filter(|workspace_root| seen.insert(workspace_root.rel_path.as_str()))
        .filter(|workspace_root| {
            workspace_root.rel_path == "Cargo.toml"
                || !has_own_package
                || !is_vendored(workspace_root)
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

/// Reads a workspace with `cargo metadata`, or else from its manifests.
fn resolve_workspace(
    root: &Path,
    workspace_root: &ManifestDocument,
    documents: &[ManifestDocument],
    document_index: Option<&DocumentIndex>,
    static_packages: &BTreeMap<PathBuf, Package>,
    toolchain: Option<&RustToolchainCommands>,
    has_failed_ancestor: impl Fn(&ManifestDocument) -> bool,
) -> ResolvedWorkspace {
    // Cargo does not look above a manifest that has a `[workspace]`.
    if workspace_root.value.get("workspace").is_none() && has_failed_ancestor(workspace_root) {
        // The manifest beside the lockfile may be the unreadable one.
        let lock = LockIndex::read_nearest(root, &workspace_root.dir);
        return resolve_from_manifests(workspace_root, documents, static_packages, lock);
    }
    document_index
        .and_then(|index| {
            resolve_with_cargo(
                root,
                workspace_root,
                documents,
                index,
                static_packages,
                toolchain,
            )
            .ok()
        })
        .unwrap_or_else(|| {
            let lock = LockIndex::read(root, &workspace_root.dir);
            resolve_from_manifests(workspace_root, documents, static_packages, lock)
        })
}

fn resolve_with_cargo(
    root: &Path,
    workspace_root: &ManifestDocument,
    documents: &[ManifestDocument],
    document_index: &DocumentIndex,
    static_packages: &BTreeMap<PathBuf, Package>,
    toolchain: Option<&RustToolchainCommands>,
) -> Result<ResolvedWorkspace> {
    let (metadata, lock) = run_cargo_metadata(
        root,
        &workspace_root.abs_path,
        documents,
        document_index,
        toolchain,
    )?;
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
    let settings = workspace_build_settings(workspace_root);
    let packages = selected
        .iter()
        .filter_map(|document| {
            let package = static_packages.get(&normalize_path(&document.dir))?;
            if workspace_root_of(document, documents).rel_path == workspace_root.rel_path {
                return Some(package.clone());
            }
            Some(Package {
                workspace_member: false,
                ..package.built_with(&settings)
            })
        })
        .collect();
    ResolvedWorkspace {
        metadata_succeeded: false,
        packages,
        documents: selected,
        lock,
    }
}

/// Adds the path dependencies outside the workspace, which Cargo builds, but not
/// as members. Returns the local packages that only replace a registry
/// dependency, and what they depend on.
fn add_dependency_packages(
    workspace: &mut ResolvedWorkspace,
    workspace_root: &ManifestDocument,
    build_settings: &WorkspaceBuildSettings,
    documents: &[ManifestDocument],
    static_packages: &BTreeMap<PathBuf, Package>,
) -> Vec<Package> {
    let dependency_dirs: Vec<_> = workspace
        .packages
        .iter()
        .flat_map(Package::path_dependency_dirs)
        .collect();
    let known_packages = workspace.packages.len();
    let (dependencies, _) = non_member_packages(
        &workspace.packages,
        dependency_dirs,
        static_packages,
        build_settings,
    );
    workspace.packages.extend(dependencies);
    let (patched_packages, _) = non_member_packages(
        &workspace.packages,
        patched_package_dirs(workspace_root),
        static_packages,
        build_settings,
    );
    for package in workspace.packages[known_packages..]
        .iter()
        .chain(&patched_packages)
    {
        workspace.documents.extend(
            documents
                .iter()
                .find(|document| document.rel_path == package.manifest_path)
                .cloned(),
        );
    }
    patched_packages
}
