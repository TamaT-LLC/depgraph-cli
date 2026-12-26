//! Resolves every Cargo workspace of the scan root.
//!
//! Cargo workspaces are independent of each other: a `[workspace]` manifest,
//! an excluded package, and a package without a parent workspace each are a
//! root of their own, and one repository can hold any number of them.

use crate::{
    manifest::{
        ManifestDocument, Package, normalize_path, package_feature_resolver, parse_packages,
        select_static_documents, workspace_cfg_profile_overrides_at,
        workspace_document_for_package, workspace_feature_resolver_at, workspace_identity,
    },
    metadata::{LockIndex, apply_lock_versions, run_cargo_metadata},
    toolchain::RustToolchainCommands,
};
use anyhow::{Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// How one workspace was read. Its packages are in `CargoWorkspaces`.
pub(crate) struct CargoWorkspace {
    /// The manifest that the workspace was read through.
    pub manifest_path: String,
    /// `cargo metadata` succeeded; otherwise the manifests were parsed.
    pub metadata_succeeded: bool,
    pub lock: LockIndex,
}

pub(crate) struct CargoWorkspaces {
    /// The primary workspace comes first.
    pub workspaces: Vec<CargoWorkspace>,
    pub packages: Vec<Package>,
    /// The index in `workspaces` of the workspace that owns each package.
    pub package_workspaces: Vec<usize>,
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

/// Reads the primary workspace, which is that of the root manifest or else of
/// the first one, and then all others. `has_failed_ancestor` tells whether a
/// manifest above the given one could not be read.
pub(crate) fn resolve_cargo_workspaces(
    root: &Path,
    documents: &[ManifestDocument],
    toolchain: Option<&RustToolchainCommands>,
    has_failed_ancestor: impl Fn(&ManifestDocument) -> bool,
) -> CargoWorkspaces {
    let mut resolved = CargoWorkspaces {
        workspaces: Vec::new(),
        packages: Vec::new(),
        package_workspaces: Vec::new(),
        documents: Vec::new(),
        unlisted_documents: Vec::new(),
        repository_identity: workspace_identity(&[], &[]),
    };
    let mut resolved_roots = BTreeSet::new();
    let mut used_manifests = BTreeSet::new();
    let mut packages_by_dir = BTreeMap::new();
    for entry in entries_in_order(documents) {
        let workspace_root = workspace_document_for_package(entry, documents).unwrap_or(entry);
        let is_done = if entry.value.get("workspace").is_some() {
            resolved_roots.contains(&entry.rel_path)
        } else {
            used_manifests.contains(&entry.rel_path)
        };
        if is_done {
            continue;
        }
        if workspace_root.rel_path != entry.rel_path
            && resolved_roots.contains(&workspace_root.rel_path)
        {
            resolved.unlisted_documents.push(entry.clone());
            continue;
        }
        let from_metadata = (!has_failed_ancestor(entry))
            .then(|| resolve_with_cargo(root, entry, documents, toolchain).ok())
            .flatten();
        let workspace = from_metadata
            .unwrap_or_else(|| resolve_from_manifests(root, workspace_root, documents));
        resolved_roots.insert(workspace_root.rel_path.clone());

        let workspace_index = resolved.workspaces.len();
        if workspace_index == 0 {
            resolved.repository_identity =
                workspace_identity(&workspace.packages, &workspace.documents);
        }
        for document in workspace.documents {
            if used_manifests.insert(document.rel_path.clone()) {
                resolved.documents.push(document);
            }
        }
        for package in workspace.packages {
            match packages_by_dir.get(&normalize_path(&package.dir)).copied() {
                None => {
                    packages_by_dir.insert(normalize_path(&package.dir), resolved.packages.len());
                    resolved.packages.push(package);
                    resolved.package_workspaces.push(workspace_index);
                }
                // Another workspace may have read the package only as a path
                // dependency. Its own workspace knows all of its targets.
                Some(index)
                    if package.workspace_member && !resolved.packages[index].workspace_member =>
                {
                    resolved.packages[index] = package;
                    resolved.package_workspaces[index] = workspace_index;
                }
                Some(_) => {}
            }
        }
        resolved.workspaces.push(CargoWorkspace {
            manifest_path: entry.rel_path.clone(),
            metadata_succeeded: workspace.metadata_succeeded,
            lock: workspace.lock,
        });
    }
    // A later workspace may have read the package as a path dependency.
    resolved
        .unlisted_documents
        .retain(|document| !used_manifests.contains(&document.rel_path));
    let mut packages: Vec<_> = std::mem::take(&mut resolved.packages)
        .into_iter()
        .zip(std::mem::take(&mut resolved.package_workspaces))
        .collect();
    packages.sort_by(|(left, _), (right, _)| left.rel_dir.cmp(&right.rel_dir));
    (resolved.packages, resolved.package_workspaces) = packages.into_iter().unzip();
    resolved
        .documents
        .sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    resolved
}

/// The primary manifest, then the `[workspace]` manifests, then the packages.
/// A package is only its own root when no workspace has it as a member.
fn entries_in_order(documents: &[ManifestDocument]) -> Vec<&ManifestDocument> {
    let Some(primary) = documents
        .iter()
        .find(|document| document.rel_path == "Cargo.toml")
        .or_else(|| documents.first())
    else {
        return Vec::new();
    };
    // Read through a package that the workspace does not list, `cargo metadata`
    // would fail for the workspace as well.
    let primary = workspace_document_for_package(primary, documents).unwrap_or(primary);
    let (workspaces, packages): (Vec<_>, Vec<_>) = documents
        .iter()
        .filter(|document| document.rel_path != primary.rel_path)
        .partition(|document| document.value.get("workspace").is_some());
    std::iter::once(primary)
        .chain(workspaces)
        .chain(packages)
        .collect()
}

fn resolve_with_cargo(
    root: &Path,
    entry: &ManifestDocument,
    documents: &[ManifestDocument],
    toolchain: Option<&RustToolchainCommands>,
) -> Result<ResolvedWorkspace> {
    let (metadata, lock) = run_cargo_metadata(root, &entry.abs_path, documents, toolchain)?;
    if !normalize_path(metadata.workspace_root()).starts_with(root) {
        bail!("cargo metadata workspace root is outside the scan root");
    }
    let (packages, documents) = metadata.into_packages(root, &lock, documents)?;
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
) -> ResolvedWorkspace {
    let selected = select_static_documents(workspace_root, documents);
    let selected_paths: BTreeSet<_> = selected
        .iter()
        .map(|document| document.rel_path.as_str())
        .collect();
    let feature_resolver = workspace_feature_resolver_at(documents, &workspace_root.dir);
    let cfg_profile_overrides = workspace_cfg_profile_overrides_at(documents, &workspace_root.dir);
    let documents_by_path: BTreeMap<_, _> = documents
        .iter()
        .map(|document| (document.rel_path.as_str(), document))
        .collect();
    let mut packages: Vec<_> = parse_packages(documents)
        .into_iter()
        .filter(|package| selected_paths.contains(package.manifest_path.as_str()))
        .collect();
    for package in &mut packages {
        package.feature_resolver = package_feature_resolver(
            documents_by_path[package.manifest_path.as_str()],
            &package.edition,
            feature_resolver,
        );
        package.cfg_profile_overrides = cfg_profile_overrides.clone();
    }
    let lock = LockIndex::read(root, &workspace_root.dir);
    apply_lock_versions(&mut packages, &lock);
    ResolvedWorkspace {
        metadata_succeeded: false,
        packages,
        documents: selected,
        lock,
    }
}
