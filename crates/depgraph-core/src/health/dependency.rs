use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use depgraph_store::{
    EdgeRecord, GraphSnapshot, MANIFEST_SITE_KINDS, NodeRecord, RUST_MACRO_SITE_KINDS, SiteRecord,
    WEB_IMPORT_SITE_KINDS, external_crate_name, health_package_name, is_health_go_node,
    macro_crate_name, rust_crate_name,
};
use serde_json::json;

use super::{
    BlockerKind, FindingBlocker, FindingEvidenceRef, FindingIdentity, FindingKind, HealthFinding,
    Remediation, SourceLocation, finding_fingerprint, finish_finding,
};
use super::{
    HealthAnalysisError,
    budget::{HealthAnalysisBudget, check_cancelled},
    python_manifest::{is_requirements_file, normalize_distribution_name},
};
use crate::analysis_plan::web_import_package_name;

/// Every reason in the Web worker's `LOCKFILE_IMPORTER_REASONS` starts with this.
const LOCKFILE_IMPORTER_REASON_PREFIX: &str = "package_instance_from_lockfile_";

/// The reason that the Go worker gives a `require` with an `// indirect` comment.
const GO_INDIRECT_REQUIREMENT_REASON: &str = "go_indirect_requirement";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestIdentity {
    pub path: String,
    pub digest: String,
    /// Names in the sections that the language worker records sites for.
    pub declared: BTreeSet<String>,
    pub drifted: bool,
}

pub(crate) fn manifest_paths_cancellable(
    snapshot: &GraphSnapshot,
    maximum_work: usize,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<BTreeSet<String>, HealthAnalysisError> {
    let mut budget = HealthAnalysisBudget::new(maximum_work);
    let mut nodes = BTreeMap::new();
    let mut paths = BTreeSet::new();
    for node in &snapshot.nodes {
        budget.step(&mut is_cancelled)?;
        nodes.insert(node.id.as_str(), node);
        if let Some(path) = node
            .properties
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
        {
            paths.insert(path.to_owned());
        }
    }
    let declaration_paths = declaration_paths(snapshot, &nodes, &mut budget, &mut is_cancelled)?;
    for site in &snapshot.sites {
        budget.step(&mut is_cancelled)?;
        if !MANIFEST_SITE_KINDS.contains(&site.kind.as_str()) {
            continue;
        }
        if let Some(source) = nodes.get(site.source.as_str()) {
            paths.insert(manifest_path_for(source, site, &declaration_paths));
        }
    }
    Ok(paths)
}

#[must_use]
pub fn analyze_dependencies(
    snapshot: &GraphSnapshot,
    manifests: &[ManifestIdentity],
) -> Vec<HealthFinding> {
    analyze_dependencies_cancellable(snapshot, manifests, usize::MAX, usize::MAX, || false)
        .expect("unbounded, non-cancellable dependency analysis cannot fail")
}

pub fn analyze_dependencies_cancellable(
    snapshot: &GraphSnapshot,
    manifests: &[ManifestIdentity],
    maximum_findings: usize,
    maximum_work: usize,
    is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<HealthFinding>, HealthAnalysisError> {
    let mut budget = HealthAnalysisBudget::new(maximum_work);
    analyze_dependencies_with_budget(
        snapshot,
        manifests,
        maximum_findings,
        &mut budget,
        is_cancelled,
    )
}

/// Dependency analysis charged to a caller-owned budget so the ranged health
/// path can report the work this phase consumed.
pub(crate) fn analyze_dependencies_with_budget(
    snapshot: &GraphSnapshot,
    manifests: &[ManifestIdentity],
    maximum_findings: usize,
    budget: &mut HealthAnalysisBudget,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<HealthFinding>, HealthAnalysisError> {
    let mut findings = Vec::new();
    let mut finding_ids = BTreeSet::new();
    let mut nodes = BTreeMap::<&str, &NodeRecord>::new();
    for node in &snapshot.nodes {
        budget.step(&mut is_cancelled)?;
        nodes.insert(node.id.as_str(), node);
    }
    let mut profiles = BTreeMap::new();
    for profile in &snapshot.profiles {
        budget.step(&mut is_cancelled)?;
        profiles.insert(profile.id.as_str(), profile);
    }
    let mut manifests_by_path = BTreeMap::new();
    for manifest in manifests {
        budget.step(&mut is_cancelled)?;
        manifests_by_path.insert(manifest.path.as_str(), manifest);
    }
    let declaration_paths = declaration_paths(snapshot, &nodes, budget, &mut is_cancelled)?;
    let manifest_scopes = manifest_scope_index(snapshot, &nodes, budget, &mut is_cancelled)?;
    let aliased_targets = aliased_targets(
        &snapshot.sites,
        |target| nodes.get(target).copied().and_then(package_name),
        || budget.step(&mut is_cancelled),
    )?;
    let usage = package_usage(
        snapshot,
        &nodes,
        &manifest_scopes,
        &aliased_targets,
        budget,
        &mut is_cancelled,
    )?;
    let mut graph_names_by_manifest = BTreeMap::<String, BTreeSet<String>>::new();
    for site in &snapshot.sites {
        budget.step(&mut is_cancelled)?;
        if !MANIFEST_SITE_KINDS.contains(&site.kind.as_str()) {
            continue;
        }
        let Some(specifier) = site.specifier.as_deref() else {
            continue;
        };
        let Some(source) = nodes.get(site.source.as_str()).copied() else {
            continue;
        };
        let manifest_path = manifest_path_for(source, site, &declaration_paths);
        let declared_name = declared_name(source, specifier);
        graph_names_by_manifest
            .entry(manifest_path.clone())
            .or_default()
            .insert(declared_name.clone());
        let matching_manifest = manifests_by_path.get(manifest_path.as_str()).copied();
        let drift = matching_manifest.is_none_or(|manifest| manifest.drifted);
        // A module requirement is only comparable to usage owners inside the
        // same repository-relative manifest scope. Keep the distinction
        // between a non-module site (which is intentionally unscoped) and a
        // module site whose manifest path is malformed: the latter must not
        // fall back to mixing owners from every manifest.
        let usage_scope =
            (site.kind == "module_requirement").then(|| canonical_manifest_scope(&manifest_path));
        let usage_scope_path = usage_scope.as_ref().and_then(|scope| scope.as_deref());
        let scope_enforced = site.kind == "module_requirement";
        let mut scope_uncertain = scope_enforced && usage_scope_path.is_none();
        let cargo_targets = external_cargo_targets(site, &nodes);
        let usage_paths = if site.kind == "module_requirement" {
            go_requirement_usage_paths(site, &nodes, budget, &mut is_cancelled)?
        } else if is_python_node(source) {
            site.target_ids.clone()
        } else if is_package_declaration(site) {
            let targets = site.target_ids.iter();
            targets
                .flat_map(|id| [id.clone(), workspace_usage_key(specifier, id)])
                .chain([specifier.to_owned()])
                .collect()
        } else if cargo_targets.is_empty() {
            vec![specifier.to_owned()]
        } else {
            // An equal package name belongs to another ecosystem.
            Vec::new()
        };
        let mut used_from_production = is_used_cargo_dependency(&usage, specifier, &cargo_targets);
        let mut used_from_test = false;
        for usage_path in usage_paths {
            if let Some(owners) = usage.by_name.get(&usage_path) {
                collect_usage_owners(
                    owners,
                    usage_scope_path,
                    scope_enforced,
                    &mut scope_uncertain,
                    &mut used_from_production,
                    &mut used_from_test,
                    budget,
                    &mut is_cancelled,
                )?;
            }
            if site.kind == "module_requirement" && !(used_from_production && used_from_test) {
                // Go manifests declare a module path while source imports may
                // point at any package below that module. The helper starts at
                // the slash-delimited prefix so this remains O(log n +
                // matching packages), and stops at the first key outside the
                // prefix. The slash boundary avoids treating a similarly named
                // module (for example foo/barista) as a use of foo/bar.
                for (_, owners) in go_module_usage_targets(&usage.by_name, &usage_path) {
                    budget.step(&mut is_cancelled)?;
                    collect_usage_owners(
                        owners,
                        usage_scope_path,
                        scope_enforced,
                        &mut scope_uncertain,
                        &mut used_from_production,
                        &mut used_from_test,
                        budget,
                        &mut is_cancelled,
                    )?;
                    if used_from_production && used_from_test {
                        break;
                    }
                }
            }
            if used_from_production && used_from_test {
                break;
            }
        }
        let production_declared = is_production_declaration(site, &manifest_path);
        let profile_coverage = dependency_profile_coverage(
            profiles.get(site.profile_id.as_str()).copied(),
            budget,
            &mut is_cancelled,
        )?;
        // `go mod tidy` adds an indirect requirement because a dependency needs it,
        // so a missing import does not make it unused.
        let usage_expected = site.reason.as_deref() != Some(GO_INDIRECT_REQUIREMENT_REASON);
        if usage_expected && !used_from_production && !used_from_test {
            push_finding(
                &mut findings,
                &mut finding_ids,
                maximum_findings,
                dependency_finding(
                    FindingKind::UnusedDependency,
                    source,
                    site,
                    specifier,
                    &manifest_path,
                    drift,
                    "declared dependency has no graph usage edges",
                    profile_coverage,
                    scope_uncertain,
                ),
            )?;
        } else if production_declared && used_from_test && !used_from_production {
            push_finding(
                &mut findings,
                &mut finding_ids,
                maximum_findings,
                dependency_finding(
                    FindingKind::TestOnlyDependency,
                    source,
                    site,
                    specifier,
                    &manifest_path,
                    drift,
                    "production dependency is only referenced from test code",
                    profile_coverage,
                    scope_uncertain,
                ),
            )?;
        }
        if let Some(manifest) = matching_manifest
            && !manifest.declared.contains(&declared_name)
        {
            push_finding(
                &mut findings,
                &mut finding_ids,
                maximum_findings,
                dependency_finding(
                    FindingKind::ManifestMismatch,
                    source,
                    site,
                    specifier,
                    &manifest_path,
                    true,
                    "graph dependency site is absent from the request-fixed manifest",
                    profile_coverage,
                    scope_uncertain,
                ),
            )?;
        }
    }
    for manifest in manifests {
        budget.step(&mut is_cancelled)?;
        let graph_names = graph_names_by_manifest.get(manifest.path.as_str());
        for declared in &manifest.declared {
            budget.step(&mut is_cancelled)?;
            if !graph_names.is_some_and(|names| names.contains(declared)) {
                push_finding(
                    &mut findings,
                    &mut finding_ids,
                    maximum_findings,
                    finish_finding(
                        FindingIdentity {
                            kind: FindingKind::ManifestMismatch,
                            subject_id: format!("manifest:{}:{declared}", manifest.path),
                            profile_scope: None,
                            witness_key: json!({
                                "dependency": declared,
                                "manifest": manifest.path
                            }),
                        },
                        "package_instance",
                        Some(SourceLocation {
                            path: manifest.path.clone(),
                            start_line: None,
                            start_column: None,
                            end_line: None,
                            end_column: None,
                        }),
                        format!(
                            "manifest {} declares {declared} but the snapshot has no matching site",
                            manifest.path
                        ),
                        vec![FindingBlocker {
                            kind: if manifest.drifted {
                                BlockerKind::ManifestDrift
                            } else {
                                BlockerKind::IncompleteCoverage
                            },
                            detail: format!("digest {}", manifest.digest),
                        }],
                        Vec::new(),
                        vec![Remediation {
                            kind: "manual-review".to_owned(),
                            detail: "rescan after aligning the live manifest and snapshot"
                                .to_owned(),
                        }],
                        Vec::new(),
                        false,
                        !manifest.drifted,
                    ),
                )?;
            }
        }
    }
    consolidate_findings(findings, budget, &mut is_cancelled)
}

fn push_finding(
    findings: &mut Vec<HealthFinding>,
    finding_ids: &mut BTreeSet<String>,
    maximum_findings: usize,
    finding: HealthFinding,
) -> Result<(), HealthAnalysisError> {
    if !finding_ids.contains(&finding.id) && finding_ids.len() >= maximum_findings {
        return Err(HealthAnalysisError::FindingLimit);
    }
    finding_ids.insert(finding.id.clone());
    findings.push(finding);
    Ok(())
}

fn consolidate_findings(
    mut findings: Vec<HealthFinding>,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<HealthFinding>, HealthAnalysisError> {
    budget.step(is_cancelled)?;
    findings.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then(left.fingerprint.cmp(&right.fingerprint))
    });
    let mut consolidated = Vec::<HealthFinding>::with_capacity(findings.len());
    for finding in findings {
        budget.step(is_cancelled)?;
        let Some(existing) = consolidated.last_mut().filter(|item| item.id == finding.id) else {
            consolidated.push(finding);
            continue;
        };
        existing.confidence = existing.confidence.min(finding.confidence);
        existing.severity = existing.severity.max(finding.severity);
        if finding.reason < existing.reason {
            existing.reason = finding.reason;
        }
        existing.blockers.extend(finding.blockers);
        existing.evidence.extend(finding.evidence);
        existing.remediations.extend(finding.remediations);
        existing.suppressions.extend(finding.suppressions);
    }
    for finding in &mut consolidated {
        budget.step(is_cancelled)?;
        finding.blockers.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then(left.detail.cmp(&right.detail))
        });
        finding.blockers.dedup();
        finding.evidence.sort_by(|left, right| {
            left.owner_type
                .cmp(&right.owner_type)
                .then(left.owner_id.cmp(&right.owner_id))
                .then(left.kind.cmp(&right.kind))
                .then(left.path.cmp(&right.path))
        });
        finding.evidence.dedup();
        finding.remediations.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then(left.detail.cmp(&right.detail))
        });
        finding.remediations.dedup();
        finding.suppressions.sort_by(|left, right| {
            left.id
                .cmp(&right.id)
                .then(left.finding_id.cmp(&right.finding_id))
                .then(left.ticket.cmp(&right.ticket))
        });
        finding.suppressions.dedup();
        finding.fingerprint = finding_fingerprint(finding);
    }
    Ok(consolidated)
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct UsageOwner {
    is_test: bool,
    manifest_scope: ManifestScope,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ManifestScope {
    Unknown,
    Unambiguous(String),
    Ambiguous,
}

fn manifest_scope_index<'a>(
    snapshot: &'a GraphSnapshot,
    nodes: &BTreeMap<&'a str, &'a NodeRecord>,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, ManifestScope>, HealthAnalysisError> {
    let mut parents = BTreeMap::<&'a str, Vec<&'a str>>::new();
    for edge in &snapshot.edges {
        budget.step(is_cancelled)?;
        // Usage edges can originate at a file, package, or semantic symbol.
        // Worker semantic declarations retain the owning package through a
        // `declares` chain, so include both structural parent relations when
        // deriving a repository-relative manifest scope.
        if !matches!(edge.kind.as_str(), "contains" | "declares")
            || !nodes.contains_key(edge.source.as_str())
            || !nodes.contains_key(edge.target.as_str())
        {
            continue;
        }
        parents
            .entry(edge.target.as_str())
            .or_default()
            .push(edge.source.as_str());
    }

    let mut scopes = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    struct ManifestScopeFrame<'a> {
        node_id: &'a str,
        next_parent: usize,
        parent_scopes: BTreeSet<String>,
        ambiguous: bool,
    }

    // Resolve the containment/declaration forest with an explicit stack. A
    // hostile graph can contain an arbitrarily deep semantic declaration chain;
    // recursive DFS would overflow the Rust stack before the health work budget
    // has a chance to stop it. Each frame keeps the same memoized, cycle-safe
    // semantics as the former recursive walk while making depth heap-bounded.
    for &root in nodes.keys() {
        budget.step(is_cancelled)?;
        if scopes.contains_key(root) {
            continue;
        }
        let Some(node) = nodes.get(root).copied() else {
            scopes.insert(root, ManifestScope::Unknown);
            continue;
        };
        if let Some(scope) = node
            .properties
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
            .and_then(canonical_manifest_scope)
        {
            scopes.insert(root, ManifestScope::Unambiguous(scope));
            continue;
        }
        if !visiting.insert(root) {
            continue;
        }

        let mut stack = vec![ManifestScopeFrame {
            node_id: root,
            next_parent: 0,
            parent_scopes: BTreeSet::new(),
            ambiguous: false,
        }];
        while !stack.is_empty() {
            let frame_index = stack.len() - 1;
            let next_parent = {
                let frame = &mut stack[frame_index];
                match parents.get(frame.node_id) {
                    Some(parent_ids) if frame.next_parent < parent_ids.len() => {
                        let parent_id = parent_ids[frame.next_parent];
                        frame.next_parent += 1;
                        Some(parent_id)
                    }
                    _ => None,
                }
            };

            let Some(parent_id) = next_parent else {
                let frame = stack.pop().expect("non-empty manifest scope stack");
                visiting.remove(frame.node_id);
                let scope = if frame.ambiguous || frame.parent_scopes.len() > 1 {
                    ManifestScope::Ambiguous
                } else if frame.parent_scopes.len() == 1 {
                    ManifestScope::Unambiguous(
                        frame
                            .parent_scopes
                            .into_iter()
                            .next()
                            .expect("one parent scope"),
                    )
                } else {
                    ManifestScope::Unknown
                };
                scopes.insert(frame.node_id, scope.clone());
                if let Some(parent_frame) = stack.last_mut() {
                    match scope {
                        ManifestScope::Unambiguous(scope) => {
                            parent_frame.parent_scopes.insert(scope);
                        }
                        ManifestScope::Ambiguous => parent_frame.ambiguous = true,
                        ManifestScope::Unknown => parent_frame.ambiguous = true,
                    }
                }
                continue;
            };

            // This is the iterative equivalent of entering a recursive child;
            // charge it before consulting the memo table so cancellation and
            // resource exhaustion remain observable at the same boundaries.
            budget.step(is_cancelled)?;
            if let Some(cached_scope) = scopes.get(parent_id) {
                match cached_scope {
                    ManifestScope::Unambiguous(scope) => {
                        stack[frame_index].parent_scopes.insert(scope.clone());
                    }
                    ManifestScope::Ambiguous | ManifestScope::Unknown => {
                        stack[frame_index].ambiguous = true;
                    }
                }
                continue;
            }
            let Some(parent) = nodes.get(parent_id).copied() else {
                scopes.insert(parent_id, ManifestScope::Unknown);
                stack[frame_index].ambiguous = true;
                continue;
            };
            if let Some(scope) = parent
                .properties
                .get("manifest_path")
                .and_then(serde_json::Value::as_str)
                .and_then(canonical_manifest_scope)
            {
                scopes.insert(parent_id, ManifestScope::Unambiguous(scope.clone()));
                stack[frame_index].parent_scopes.insert(scope);
                continue;
            }
            if visiting.insert(parent_id) {
                stack.push(ManifestScopeFrame {
                    node_id: parent_id,
                    next_parent: 0,
                    parent_scopes: BTreeSet::new(),
                    ambiguous: false,
                });
            } else {
                // Structural cycles make ownership indeterminate. Propagate
                // that state through every dependent frame so another parent
                // cannot accidentally make the result look unambiguous.
                stack[frame_index].ambiguous = true;
            }
        }
    }
    Ok(scopes)
}

/// The names that npm manifests declare each target under, by node ID.
pub(super) type DeclaredNames<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// Only the targets with an alias such as `"old-lib": "npm:lib@^1"`, where the
/// node has the name of the installed package instead of the declared one.
pub(super) fn aliased_targets<'a, E>(
    sites: &'a [SiteRecord],
    installed_name: impl Fn(&str) -> Option<String>,
    mut step: impl FnMut() -> Result<(), E>,
) -> Result<DeclaredNames<'a>, E> {
    let mut targets = DeclaredNames::new();
    for site in sites {
        step()?;
        let Some(declared) = site.specifier.as_deref() else {
            continue;
        };
        if !is_package_declaration(site) {
            continue;
        }
        for target in &site.target_ids {
            step()?;
            targets.entry(target.as_str()).or_default().insert(declared);
        }
    }
    targets.retain(|target, declared| {
        installed_name(target).is_some_and(|name| declared.iter().any(|alias| *alias != name))
    });
    Ok(targets)
}

/// The keys of [`PackageUsage::by_name`] that a usage of the package counts for. An
/// import says which name it means; any other usage may mean every declared name, so
/// it counts for the node that they share.
fn usage_names(
    package: String,
    target: &NodeRecord,
    declared: Option<&BTreeSet<&str>>,
    site: Option<&SiteRecord>,
    importer: &NodeRecord,
) -> Vec<String> {
    if let Some(site) = site
        && let Some(name) = imported_package_name(site, importer)
    {
        if name == package {
            return vec![package];
        }
        if declared.is_some_and(|declared| declared.contains(name)) {
            return vec![name.to_owned()];
        }
        // The lockfile proves that the import means another declaration, such
        // as one in `devDependencies`, which has no site.
        if is_locked_import(site) {
            return Vec::new();
        }
    }
    if declared.is_some() {
        vec![package, target.id.clone()]
    } else {
        vec![package]
    }
}

fn is_locked_import(site: &SiteRecord) -> bool {
    site.reason
        .as_deref()
        .is_some_and(|reason| reason.contains(LOCKFILE_IMPORTER_REASON_PREFIX))
}

/// Equal owners are kept once, so that each of the packages that declare one
/// dependency does not visit every use of it.
type UsageOwners = BTreeSet<UsageOwner>;

#[derive(Default)]
struct PackageUsage<'a> {
    /// Keyed by the package name, by the node ID of a Python distribution or of a
    /// package with an alias, or by [`workspace_usage_key`].
    by_name: BTreeMap<String, UsageOwners>,
    /// The external nodes that Cargo dependencies resolve to and code uses. They
    /// carry no package name.
    cargo_nodes: BTreeSet<&'a str>,
    /// The crates that Rust HIR or a qualified macro path names.
    rust_crates: BTreeSet<String>,
}

fn package_usage<'a>(
    snapshot: &'a GraphSnapshot,
    nodes: &BTreeMap<&str, &'a NodeRecord>,
    manifest_scopes: &BTreeMap<&str, ManifestScope>,
    aliased_targets: &DeclaredNames<'_>,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<PackageUsage<'a>, HealthAnalysisError> {
    let mut sites = BTreeMap::new();
    let mut workspace = WorkspaceDependencies::new();
    for site in &snapshot.sites {
        budget.step(is_cancelled)?;
        sites.insert(site.id.as_str(), site);
        if !is_package_declaration(site) {
            continue;
        }
        let Some(name) = site.specifier.as_deref() else {
            continue;
        };
        for id in &site.target_ids {
            budget.step(is_cancelled)?;
            let package = nodes.get(id.as_str()).copied();
            if let Some(directory) = package.and_then(package_directory) {
                let dependency = workspace.entry(name).or_default();
                dependency.declared_by.insert(site.source.as_str());
                dependency.directories.insert(id.as_str(), directory);
            }
        }
    }
    let mut usage = PackageUsage::default();
    for edge in &snapshot.edges {
        budget.step(is_cancelled)?;
        if matches!(
            edge.kind.as_str(),
            "depends_on" | "build_depends_on" | "contains" | "declares"
        ) {
            continue;
        }
        let Some(target) = nodes.get(edge.target.as_str()) else {
            continue;
        };
        let Some(source) = nodes.get(edge.source.as_str()) else {
            continue;
        };
        let site = edge
            .site_id
            .as_deref()
            .and_then(|id| sites.get(id))
            .copied();
        if let Some(crate_name) = named_crate(target, site) {
            usage.rust_crates.insert(crate_name);
        } else if is_cargo_node(target) {
            usage.cargo_nodes.insert(target.id.as_str());
        }
        let owner = || UsageOwner {
            is_test: is_test_node(source, edge),
            manifest_scope: manifest_scopes
                .get(edge.source.as_str())
                .cloned()
                .unwrap_or(ManifestScope::Unknown),
        };
        let Some(package) = usage_key(target) else {
            if let Some(name) = site.and_then(|site| imported_package_name(site, source))
                && let Some(dependency) = workspace.get(name)
            {
                for (id, directory) in &dependency.directories {
                    budget.step(is_cancelled)?;
                    if uses_workspace_dependency(dependency, directory, source, target) {
                        let owners = usage.by_name.entry(workspace_usage_key(name, id));
                        owners.or_default().insert(owner());
                    }
                }
            }
            continue;
        };
        // A local Go replacement can resolve an import of the requested module
        // to a package whose declared module path is different. Retain the
        // import site's specifier as a usage key so the requirement is credited
        // only when the source actually imports its requested path; a direct
        // import of the replacement module must not hide an unused requirement.
        if is_go_node(target)
            && matches!(edge.kind.as_str(), "imports" | "side_effect_imports")
            && let Some(site) = site
            && matches!(site.kind.as_str(), "import" | "side_effect_import")
            && let Some(specifier) = site.specifier.as_deref()
            && is_go_module_path(specifier)
            && specifier != package.as_str()
        {
            usage
                .by_name
                .entry(specifier.to_owned())
                .or_default()
                .insert(owner());
        }
        let declared = aliased_targets.get(target.id.as_str());
        for name in usage_names(package, target, declared, site, source) {
            usage.by_name.entry(name).or_default().insert(owner());
        }
    }
    Ok(usage)
}

/// The usage of a package of the repository through the dependency `name`. Another
/// dependency can have the same package under its own name.
fn workspace_usage_key(name: &str, package_id: &str) -> String {
    format!("{name}\0{package_id}")
}

/// The packages of the repository that `package.json` files declare, by the declared
/// name.
type WorkspaceDependencies<'a> = BTreeMap<&'a str, WorkspaceDependency<'a>>;

#[derive(Default)]
struct WorkspaceDependency<'a> {
    declared_by: BTreeSet<&'a str>,
    /// The directory of each package that a declaration resolved to, by its node ID.
    directories: BTreeMap<&'a str, &'a Path>,
}

/// The package that a Web import names.
fn imported_package_name<'a>(site: &'a SiteRecord, importer: &NodeRecord) -> Option<&'a str> {
    // The Go and Python workers give their imports the same kinds, and the specifier of
    // a computed import is source text.
    if !WEB_IMPORT_SITE_KINDS.contains(&site.kind.as_str())
        || is_go_node(importer)
        || is_python_node(importer)
        || site.reason.as_deref() == Some("computed_specifier")
    {
        return None;
    }
    let specifier = site.specifier.as_deref()?;
    // `#name` is an entry of `imports`, which can lead to any package.
    (!specifier.starts_with('#')).then(|| web_import_package_name(specifier))
}

/// Whether an import that names a dependency uses the package in `directory`. The name
/// can also be a path alias, so the target has to be a file of the package, or unknown
/// while the entry point is not built. A file inside the directory belongs to the
/// package itself unless the package of that file declares the dependency too.
fn uses_workspace_dependency(
    dependency: &WorkspaceDependency<'_>,
    directory: &Path,
    importer: &NodeRecord,
    target: &NodeRecord,
) -> bool {
    let is_inside = |node| {
        string_property(node, "path").is_some_and(|path| Path::new(path).starts_with(directory))
    };
    let is_declared_by_importer = string_property(importer, "package_id")
        .is_some_and(|package| dependency.declared_by.contains(package));
    (target.kind == "unknown_target" || is_inside(target))
        && (is_declared_by_importer || !is_inside(importer))
}

/// A declaration of `package.json` or of a Python manifest.
pub(super) fn is_package_declaration(site: &SiteRecord) -> bool {
    matches!(
        site.kind.as_str(),
        "package_dependency" | "package_peer_dependency" | "package_optional_dependency"
    )
}

/// The directory of a package of the repository. An external package has no manifest
/// there.
pub(super) fn package_directory(package: &NodeRecord) -> Option<&Path> {
    string_property(package, "manifest_path").and_then(|path| Path::new(path).parent())
}

fn external_cargo_targets<'a>(
    declaration: &'a SiteRecord,
    nodes: &BTreeMap<&str, &NodeRecord>,
) -> Vec<&'a str> {
    let targets = declaration.target_ids.iter().map(String::as_str);
    targets
        .filter(|target| nodes.get(target).is_some_and(|node| is_cargo_node(node)))
        .collect()
}

/// Whether code uses an external Cargo dependency, by the node it resolves to or by
/// the name that code gives it. This counts as production usage even in a test: the
/// Rust worker does not record every path, so production code may use it too.
fn is_used_cargo_dependency(
    usage: &PackageUsage<'_>,
    dependency: &str,
    cargo_targets: &[&str],
) -> bool {
    !cargo_targets.is_empty()
        && (usage.rust_crates.contains(&rust_crate_name(dependency))
            || cargo_targets
                .iter()
                .any(|target| usage.cargo_nodes.contains(target)))
}

/// An external Cargo package. It has a version requirement and no name.
pub(super) fn is_cargo_node(node: &NodeRecord) -> bool {
    node.kind == "external_system" && string_property(node, "ecosystem") == Some("cargo")
}

/// The crate that a node of Rust HIR or the path of a macro names.
fn named_crate(target: &NodeRecord, site: Option<&SiteRecord>) -> Option<String> {
    external_crate_name(text_property(target)).or_else(|| {
        let site = site.filter(|site| RUST_MACRO_SITE_KINDS.contains(&site.kind.as_str()))?;
        macro_crate_name(site.specifier.as_deref()?).map(str::to_owned)
    })
}

pub(super) fn string_property<'a>(node: &'a NodeRecord, key: &str) -> Option<&'a str> {
    node.properties.get(key).and_then(serde_json::Value::as_str)
}

#[allow(clippy::too_many_arguments)]
fn collect_usage_owners(
    owners: &UsageOwners,
    manifest_scope: Option<&str>,
    scope_enforced: bool,
    scope_uncertain: &mut bool,
    used_from_production: &mut bool,
    used_from_test: &mut bool,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<(), HealthAnalysisError> {
    for owner in owners {
        budget.step(is_cancelled)?;
        if scope_enforced {
            match (manifest_scope, &owner.manifest_scope) {
                (Some(expected), ManifestScope::Unambiguous(actual)) if actual == expected => {}
                (Some(_), ManifestScope::Unambiguous(_)) => continue,
                (Some(_), ManifestScope::Ambiguous | ManifestScope::Unknown) => {
                    *scope_uncertain = true;
                    continue;
                }
                (None, _) => {
                    *scope_uncertain = true;
                    continue;
                }
            }
        }
        if owner.is_test {
            *used_from_test = true;
        } else {
            *used_from_production = true;
        }
        if *used_from_production && *used_from_test {
            break;
        }
    }
    Ok(())
}

fn go_requirement_usage_paths(
    site: &SiteRecord,
    nodes: &BTreeMap<&str, &NodeRecord>,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<String>, HealthAnalysisError> {
    let mut paths = BTreeSet::new();
    if let Some(specifier) = site.specifier.as_deref() {
        paths.insert(specifier.to_owned());
    }
    for target_id in &site.target_ids {
        budget.step(is_cancelled)?;
        let Some(target) = nodes.get(target_id.as_str()).copied() else {
            continue;
        };
        // The requested path identifies the requirement declared by go.mod;
        // resolved module/package/replace paths describe the replacement and
        // must not make that requirement look used by themselves.
        let Some(path) = target
            .properties
            .get("requested_module_path")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        if is_go_module_path(path) {
            paths.insert(path.to_owned());
        }
    }
    Ok(paths.into_iter().collect())
}

pub(super) fn is_go_module_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('.')
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
}

pub(super) fn is_go_node(node: &NodeRecord) -> bool {
    is_health_go_node(text_property(node))
}

fn text_property<'a>(node: &'a NodeRecord) -> impl Fn(&str) -> Option<Cow<'a, str>> {
    |key| node.properties.get(key)?.as_str().map(Cow::Borrowed)
}

/// Only the Web worker records the package manager of a package.
pub(super) fn is_npm_package(node: &NodeRecord) -> bool {
    node.properties.get("package_manager").is_some()
}

/// Return only package usage keys below a Go module path.
///
/// `BTreeMap::range` seeks to the first slash-delimited prefix in O(log n);
/// `take_while` then visits only matching subpackages, preserving the
/// analyzer's bounded work accounting.
fn go_module_usage_targets<'a>(
    usage_targets: &'a BTreeMap<String, UsageOwners>,
    module_path: &str,
) -> impl Iterator<Item = (&'a String, &'a UsageOwners)> {
    let prefix = format!("{module_path}/");
    usage_targets
        .range(prefix.clone()..)
        .take_while(move |(used_package, _)| used_package.starts_with(&prefix))
}

fn is_test_node(node: &NodeRecord, edge: &EdgeRecord) -> bool {
    let path = node
        .properties
        .get("path")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    path.contains("/tests/")
        || path.starts_with("tests/")
        || path.contains("_test.")
        || path.ends_with("_test.go")
        || path.contains(".test.")
        || path.contains(".spec.")
        || edge.environment == "test"
        || node
            .properties
            .get("test")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        || node
            .properties
            .get("target_kind")
            .and_then(|value| value.as_str())
            == Some("test")
}

fn is_production_declaration(site: &SiteRecord, manifest_path: &str) -> bool {
    // A Python requirements file lists an environment and does not say which
    // entries are only for development.
    !matches!(site.kind.as_str(), "package_peer_dependency")
        && !is_requirements_file(manifest_path)
        && site.condition.get("dev").and_then(|value| value.as_bool()) != Some(true)
        && site.condition.get("kind").and_then(|value| value.as_str()) != Some("dev")
}

pub(super) fn package_name(node: &NodeRecord) -> Option<String> {
    health_package_name(text_property(node)).map(Cow::into_owned)
}

/// What the usages of a package are grouped by. A Python distribution carries no
/// package name, so its node stands for it.
pub(super) fn usage_key(node: &NodeRecord) -> Option<String> {
    if is_python_distribution(node) {
        Some(node.id.clone())
    } else {
        package_name(node)
    }
}

pub(super) fn is_python_distribution(node: &NodeRecord) -> bool {
    node.kind == "external_system" && string_property(node, "ecosystem") == Some("pypi")
}

fn is_python_node(node: &NodeRecord) -> bool {
    string_property(node, "language") == Some("python")
}

/// The name under which a declaration is compared with its manifest.
fn declared_name(package: &NodeRecord, specifier: &str) -> String {
    if is_python_node(package) {
        normalize_distribution_name(specifier)
    } else {
        specifier.to_owned()
    }
}

/// A Python directory can hold several manifests, so its package names none and only
/// the evidence of a declaration does.
pub(super) fn needs_declaration_evidence(site: &SiteRecord, package: &NodeRecord) -> bool {
    MANIFEST_SITE_KINDS.contains(&site.kind.as_str())
        && string_property(package, "manifest_path").is_none()
}

/// The manifests that only the evidence of a declaration names, by site ID. Work is
/// charged for these declarations alone, so other languages do not pay for them.
/// Every row still observes cancellation.
fn declaration_paths<'a>(
    snapshot: &'a GraphSnapshot,
    nodes: &BTreeMap<&str, &NodeRecord>,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, &'a str>, HealthAnalysisError> {
    let mut declarations = BTreeSet::new();
    for site in &snapshot.sites {
        check_cancelled(is_cancelled)?;
        if nodes
            .get(site.source.as_str())
            .is_some_and(|package| needs_declaration_evidence(site, package))
        {
            budget.step(is_cancelled)?;
            declarations.insert(site.id.as_str());
        }
    }
    let mut paths = BTreeMap::new();
    for evidence in &snapshot.evidence {
        check_cancelled(is_cancelled)?;
        if evidence.owner_type == "site" && declarations.contains(evidence.owner_id.as_str()) {
            budget.step(is_cancelled)?;
            paths
                .entry(evidence.owner_id.as_str())
                .or_insert(evidence.path.as_str());
        }
    }
    Ok(paths)
}

fn manifest_path_for(
    package: &NodeRecord,
    site: &SiteRecord,
    declaration_paths: &BTreeMap<&str, &str>,
) -> String {
    if let Some(path) = string_property(package, "manifest_path")
        .or_else(|| declaration_paths.get(site.id.as_str()).copied())
    {
        return path.to_owned();
    }
    match site.kind.as_str() {
        "cargo_dependency" => "Cargo.toml".to_owned(),
        "module_requirement" => "go.mod".to_owned(),
        _ => "package.json".to_owned(),
    }
}

pub(super) fn canonical_manifest_scope(path: &str) -> Option<String> {
    let path = path.strip_prefix("./").unwrap_or(path);
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return None;
    }
    Some(path.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn dependency_finding(
    kind: FindingKind,
    source: &NodeRecord,
    site: &SiteRecord,
    specifier: &str,
    manifest_path: &str,
    drift: bool,
    reason: &str,
    profile_coverage: DependencyProfileCoverage,
    scope_uncertain: bool,
) -> HealthFinding {
    let mut blockers = Vec::new();
    if drift {
        blockers.push(FindingBlocker {
            kind: BlockerKind::ManifestDrift,
            detail: format!("{manifest_path} drifted from the snapshot file record"),
        });
    }
    if site.resolution_status == "candidates" {
        blockers.push(FindingBlocker {
            kind: BlockerKind::Candidate,
            detail: format!("site {} is a candidate", site.id),
        });
    }
    if site.resolution_status == "unresolved" {
        blockers.push(FindingBlocker {
            kind: BlockerKind::Unresolved,
            detail: format!("site {} is unresolved", site.id),
        });
    }
    if scope_uncertain {
        blockers.push(FindingBlocker {
            kind: BlockerKind::IncompleteCoverage,
            detail: format!(
                "manifest scope for dependency usage in {manifest_path} is missing or ambiguous"
            ),
        });
    }
    if kind != FindingKind::ManifestMismatch && is_python_node(source) {
        blockers.push(FindingBlocker {
            kind: BlockerKind::IncompleteCoverage,
            detail: format!(
                "the modules and commands that {specifier} provides are unknown, so a use under another name is not visible"
            ),
        });
    }
    if !profile_coverage.analyzed {
        blockers.push(FindingBlocker {
            kind: BlockerKind::ProfileNotAnalyzed,
            detail: format!("profile {} is absent from the snapshot", site.profile_id),
        });
    } else if !profile_coverage.syntax_complete {
        blockers.push(FindingBlocker {
            kind: BlockerKind::IncompleteCoverage,
            detail: format!(
                "profile {} has no syntax-complete coverage",
                site.profile_id
            ),
        });
    }
    finish_finding(
        FindingIdentity {
            kind,
            subject_id: source.id.clone(),
            profile_scope: None,
            witness_key: json!({
                "dependency": specifier,
                "manifest": manifest_path
            }),
        },
        source.kind.clone(),
        Some(SourceLocation {
            path: manifest_path.to_owned(),
            start_line: None,
            start_column: None,
            end_line: None,
            end_column: None,
        }),
        format!("{reason}: {specifier}"),
        blockers,
        vec![FindingEvidenceRef {
            owner_type: "site".to_owned(),
            owner_id: site.id.clone(),
            kind: site.kind.clone(),
            path: manifest_path.to_owned(),
        }],
        vec![Remediation {
            kind: "manual-review".to_owned(),
            detail: "remove or relocate the dependency after reviewing blockers".to_owned(),
        }],
        Vec::new(),
        false,
        !drift && profile_coverage.semantic_complete,
    )
}

#[derive(Clone, Copy)]
struct DependencyProfileCoverage {
    analyzed: bool,
    syntax_complete: bool,
    semantic_complete: bool,
}

fn dependency_profile_coverage(
    profile: Option<&depgraph_store::ProfileRecord>,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<DependencyProfileCoverage, HealthAnalysisError> {
    let Some(profile) = profile else {
        return Ok(DependencyProfileCoverage {
            analyzed: false,
            syntax_complete: false,
            semantic_complete: false,
        });
    };
    let mut syntax_complete = false;
    let mut semantic_complete = false;
    if let Some(coverage) = &profile.coverage {
        for level in &coverage.completeness {
            budget.step(is_cancelled)?;
            if level == "semantic-complete" || level.ends_with("+semantic-complete") {
                syntax_complete = true;
                semantic_complete = true;
            } else if level == "syntax-complete" || level.ends_with("+syntax-complete") {
                syntax_complete = true;
            }
        }
    }
    Ok(DependencyProfileCoverage {
        analyzed: true,
        syntax_complete,
        semantic_complete,
    })
}

#[cfg(test)]
mod tests {
    use depgraph_store::{
        CoverageRecord, EdgeRecord, EvidenceRecord, GraphSnapshot, NodeRecord, ProfileRecord,
        ScanRecord, SiteRecord,
    };
    use serde_json::json;

    use super::*;
    use crate::health::{BlockerKind, Confidence};

    /// Run every dependency scenario through the SQL projection as well as
    /// the full graph, comparing the complete finding payloads.
    fn analyze_dependencies(
        snapshot: &GraphSnapshot,
        manifests: &[ManifestIdentity],
    ) -> Vec<HealthFinding> {
        let expected = super::analyze_dependencies(snapshot, manifests);
        let projected = project_snapshot(snapshot, 1_000_000);
        assert_eq!(
            manifest_paths_cancellable(snapshot, usize::MAX, || false).unwrap(),
            manifest_paths_cancellable(&projected, usize::MAX, || false).unwrap(),
        );
        assert_eq!(expected, super::analyze_dependencies(&projected, manifests));
        expected
    }

    fn project_snapshot(snapshot: &GraphSnapshot, maximum_work: u64) -> GraphSnapshot {
        let temporary = tempfile::tempdir().unwrap();
        let mut store = depgraph_store::Store::open(temporary.path().join("graph.sqlite")).unwrap();
        store
            .start_scan(&snapshot.scan.id, temporary.path(), false)
            .unwrap();
        let mut seq = 0_u64;
        for (event, key, records) in [
            (
                "profile_declared",
                "profile",
                serde_json::to_value(&snapshot.profiles).unwrap(),
            ),
            (
                "node_upsert",
                "node",
                serde_json::to_value(&snapshot.nodes).unwrap(),
            ),
            (
                "dependency_site",
                "site",
                serde_json::to_value(&snapshot.sites).unwrap(),
            ),
            (
                "edge_upsert",
                "edge",
                serde_json::to_value(&snapshot.edges).unwrap(),
            ),
        ] {
            for record in records.as_array().unwrap() {
                seq += 1;
                let mut payload = json!({
                    "event": event, "protocol_version": "1.0", "scan_id": snapshot.scan.id,
                    "adapter": "dependency-fixture", "adapter_version": "1.0", "seq": seq,
                });
                payload[key] = record.clone();
                if key == "site" {
                    payload[key]["evidence"] = snapshot
                        .evidence
                        .iter()
                        .filter(|evidence| {
                            evidence.owner_type == "site" && record["id"] == evidence.owner_id
                        })
                        .map(|evidence| serde_json::to_value(evidence).unwrap())
                        .collect();
                }
                store.ingest_event(&payload).unwrap();
            }
        }
        for profile in &snapshot.profiles {
            if let Some(coverage) = &profile.coverage {
                seq += 1;
                store.ingest_event(&json!({
                    "event": "profile_completed", "protocol_version": "1.0", "scan_id": snapshot.scan.id,
                    "adapter": "dependency-fixture", "adapter_version": "1.0", "seq": seq,
                    "profile_id": profile.id, "coverage": coverage,
                })).unwrap();
            }
        }
        // Analyzer unit cases intentionally include incomplete/malformed
        // graph references. Exercise the plain attempt loader without
        // pretending those inputs satisfy completed-snapshot validation.
        let identity = store
            .resolve_health_input(depgraph_store::HealthInputSelector::Attempt(
                &snapshot.scan.id,
            ))
            .unwrap();
        let mut budget = depgraph_store::CountingHealthWorkBudget::new(maximum_work);
        crate::health::dependency_projection::load(&store, &identity, &mut budget).unwrap()
    }

    #[test]
    fn dependency_projection_ignores_unrelated_graph_work_without_changing_findings() {
        let mut snapshot = graph(
            vec![
                package("root", "app", "Cargo.toml"),
                package("pkg:used", "used", "Cargo.toml"),
                package("pkg:unused", "unused", "Cargo.toml"),
                file("owner", "tests/test.rs"),
                file("noise", "src/noise.rs"),
            ],
            vec![
                dep_site("used", "root", "used"),
                dep_site("unused", "root", "unused"),
            ],
            vec![usage_edge("owner", "pkg:used")],
        );
        for index in 0..2_000 {
            let node_id = format!("noise-node:{index}");
            let mut node = file(&node_id, &format!("src/noise-{index}.rs"));
            node.properties["content_hash"] = json!(format!("sha256:noise-{index}"));
            snapshot.nodes.push(node);
            let mut site = dep_site(&format!("noise:{index}"), &node_id, "irrelevant");
            site.kind = "call".to_owned();
            site.target_ids = vec![node_id.clone()];
            let mut edge = usage_edge(&node_id, &node_id);
            edge.id = format!("noise:{index}");
            edge.site_id = Some(site.id.clone());
            snapshot.sites.push(site);
            snapshot.edges.push(edge);
        }
        let manifests = vec![ManifestIdentity {
            path: "Cargo.toml".to_owned(),
            digest: "fixed".to_owned(),
            declared: BTreeSet::from(["used".to_owned(), "unused".to_owned()]),
            drifted: false,
        }];
        let expected = super::analyze_dependencies(&snapshot, &manifests);
        assert!(
            expected
                .iter()
                .any(|finding| finding.kind == FindingKind::TestOnlyDependency)
        );
        assert!(
            expected
                .iter()
                .any(|finding| finding.kind == FindingKind::UnusedDependency)
        );
        assert_eq!(
            analyze_dependencies_cancellable(&snapshot, &manifests, 100, 500, || false),
            Err(HealthAnalysisError::ResourceExhausted)
        );
        let projected = project_snapshot(&snapshot, 500);
        assert_eq!(projected.edges.len(), 1);
        assert_eq!(projected.sites.len(), 2);
        assert_eq!(
            expected,
            analyze_dependencies_cancellable(&projected, &manifests, 100, 500, || false).unwrap()
        );
    }

    #[test]
    fn dependency_projection_preserves_manifest_paths_and_conflicting_hashes() {
        let mut nodes = Vec::new();
        for (id, hash) in [
            ("first", "sha256:a"),
            ("duplicate", "sha256:a"),
            ("conflict", "sha256:b"),
        ] {
            let mut node = file(id, "nested/go.mod");
            node.properties["manifest_path"] = json!("nested/go.mod");
            node.properties["content_hash"] = json!(hash);
            // content_hash takes precedence over content_digest in drift checks.
            node.properties["content_digest"] = json!("sha256:ignored");
            nodes.push(node);
        }
        let mut discovered = file("discovered", "other/source.go");
        discovered.properties["manifest_path"] = json!("other/go.mod");
        nodes.push(discovered);
        let snapshot = graph(nodes, Vec::new(), Vec::new());
        let projected = project_snapshot(&snapshot, 500);
        assert_eq!(projected.nodes.len(), 3);
        assert_eq!(
            manifest_paths_cancellable(&projected, 500, || false).unwrap(),
            BTreeSet::from(["nested/go.mod".to_owned(), "other/go.mod".to_owned()])
        );
        let hashes: BTreeSet<_> = projected
            .nodes
            .iter()
            .filter(|node| node.properties["path"] == "nested/go.mod")
            .map(|node| node.properties["content_hash"].as_str().unwrap())
            .collect();
        assert_eq!(hashes, BTreeSet::from(["sha256:a", "sha256:b"]));
    }

    #[test]
    fn dependency_projection_preserves_package_precedence_and_literal_prefixes() {
        for (properties, specifier, alias, used) in [
            (
                json!({"language":"go", "import_path":"example.test/used/sub", "name":"wrong"}),
                "example.test/used",
                false,
                true,
            ),
            (
                json!({"ecosystem":"go", "import_path":42, "package_path":"example.test/used/sub", "name":"wrong"}),
                "example.test/used",
                false,
                true,
            ),
            (
                json!({"language":"go", "package_path":{}, "module_path":"example.test/used/sub"}),
                "example.test/used",
                false,
                true,
            ),
            (json!({"name":42, "package":"used"}), "used", false, true),
            (
                json!({"name":{}, "package":false, "package_name":17, "module_path":"used"}),
                "used",
                false,
                true,
            ),
            (
                json!({"name":"wrong", "package":"used"}),
                "used",
                false,
                false,
            ),
            (
                json!({"language":"go", "import_path":"wrong", "package_path":"example.test/used/sub"}),
                "example.test/used",
                false,
                false,
            ),
            (
                json!({"language":"go", "package_path":"example.test/used-other/sub"}),
                "example.test/used",
                false,
                false,
            ),
            (
                json!({"language":"go", "package_path":"example.test/u_%é\u{0}x/sub"}),
                "example.test/u_%é\u{0}x",
                false,
                true,
            ),
            (
                json!({"language":"go", "package_path":"example.test/replacement/sub"}),
                "example.test/u_%é\u{0}x",
                true,
                true,
            ),
        ] {
            let mut target = file("target", "src/target.go");
            target.kind = "symbol".to_owned();
            target.properties = properties;
            let go = is_go_node(&target);
            let (language, manifest, kind) = if go {
                ("go", "go.mod", "module_requirement")
            } else {
                ("rust", "Cargo.toml", "cargo_dependency")
            };
            let mut sites = vec![ecosystem_site(
                "declaration",
                "app",
                kind,
                "profile",
                specifier,
                "target",
                json!({}),
            )];
            let mut edge = ecosystem_usage_edge("usage", "owner", "target", "profile");
            if alias {
                sites.push(ecosystem_site(
                    "alias",
                    "owner",
                    "import",
                    "profile",
                    &format!("{specifier}/sub"),
                    "target",
                    json!({}),
                ));
                edge.site_id = Some("alias".to_owned());
            }
            let snapshot = ecosystem_graph(
                ecosystem_profile("profile", language),
                vec![
                    ecosystem_package("app", "example.test/app", manifest, language),
                    ecosystem_file_with_manifest("owner", "src/main.go", language, manifest),
                    target,
                ],
                sites,
                vec![edge],
            );
            let findings = analyze_dependencies(
                &snapshot,
                &[ManifestIdentity {
                    path: manifest.to_owned(),
                    digest: "fixed".to_owned(),
                    declared: BTreeSet::from([specifier.to_owned()]),
                    drifted: false,
                }],
            );
            assert_eq!(findings.is_empty(), used);
            if !used {
                assert_eq!(findings[0].kind, FindingKind::UnusedDependency);
            }
        }
    }

    fn empty_scan() -> ScanRecord {
        ScanRecord {
            id: "scan-dep".to_owned(),
            root: "/tmp/fixture".to_owned(),
            status: "completed".to_owned(),
            strict: false,
            started_at: "2026-01-01T00:00:00Z".to_owned(),
            completed_at: Some("2026-01-01T00:00:01Z".to_owned()),
            project_code_executed: false,
            error: None,
            parent_snapshot_id: None,
            source_revision: Some("b".repeat(40)),
            health_policy_config_digest: None,
            health_analyzer_version: None,
            health_finding_contract_version: None,
        }
    }

    fn package(id: &str, name: &str, manifest: &str) -> NodeRecord {
        NodeRecord {
            id: id.to_owned(),
            kind: "package_instance".to_owned(),
            locator: format!("pkg://{name}"),
            display_name: name.to_owned(),
            properties: json!({
                "name": name,
                "manifest_path": manifest,
                "language": "rust"
            }),
        }
    }

    fn file(id: &str, path: &str) -> NodeRecord {
        NodeRecord {
            id: id.to_owned(),
            kind: "file".to_owned(),
            locator: format!("repo://{path}"),
            display_name: path.to_owned(),
            properties: json!({"path": path, "language": "rust"}),
        }
    }

    fn dep_site(id: &str, source: &str, specifier: &str) -> SiteRecord {
        SiteRecord {
            id: id.to_owned(),
            source: source.to_owned(),
            kind: "cargo_dependency".to_owned(),
            specifier: Some(specifier.to_owned()),
            profile_id: "rust:lib".to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({}),
            target_ids: vec![format!("pkg:{specifier}")],
            reason: None,
        }
    }

    fn usage_edge(source: &str, target: &str) -> EdgeRecord {
        EdgeRecord {
            id: format!("edge:{source}->{target}"),
            site_id: None,
            source: source.to_owned(),
            target: target.to_owned(),
            kind: "imports".to_owned(),
            phase: "source".to_owned(),
            environment: "host".to_owned(),
            profile_id: "rust:lib".to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({}),
            generated: false,
        }
    }

    fn structural_edge(id: &str, source: &str, target: &str, kind: &str) -> EdgeRecord {
        EdgeRecord {
            id: id.to_owned(),
            site_id: None,
            source: source.to_owned(),
            target: target.to_owned(),
            kind: kind.to_owned(),
            phase: "source".to_owned(),
            environment: "host".to_owned(),
            profile_id: "profile:go-scope".to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({}),
            generated: false,
        }
    }

    fn graph(
        nodes: Vec<NodeRecord>,
        sites: Vec<SiteRecord>,
        edges: Vec<EdgeRecord>,
    ) -> GraphSnapshot {
        GraphSnapshot {
            scan: empty_scan(),
            profiles: vec![ProfileRecord {
                id: "rust:lib".to_owned(),
                language: "rust".to_owned(),
                toolchain: None,
                command: None,
                target: None,
                features: Vec::new(),
                environment: json!({}),
                source_revision: None,
                properties: json!({}),
                coverage: Some(CoverageRecord {
                    completeness: vec!["semantic-complete".to_owned()],
                    ..CoverageRecord::default()
                }),
            }],
            nodes,
            sites,
            edges,
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: depgraph_store::ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        }
    }

    fn ecosystem_profile(id: &str, language: &str) -> ProfileRecord {
        ProfileRecord {
            id: id.to_owned(),
            language: language.to_owned(),
            toolchain: None,
            command: None,
            target: None,
            features: Vec::new(),
            environment: json!({}),
            source_revision: None,
            properties: json!({}),
            coverage: Some(CoverageRecord {
                completeness: vec!["semantic-complete".to_owned()],
                ..CoverageRecord::default()
            }),
        }
    }

    fn ecosystem_package(id: &str, name: &str, manifest: &str, language: &str) -> NodeRecord {
        NodeRecord {
            id: id.to_owned(),
            kind: "package_instance".to_owned(),
            locator: format!("package://{name}"),
            display_name: name.to_owned(),
            properties: json!({
                "name": name,
                "manifest_path": manifest,
                "language": language,
                "module_path": name
            }),
        }
    }

    fn ecosystem_file(id: &str, path: &str, language: &str) -> NodeRecord {
        NodeRecord {
            id: id.to_owned(),
            kind: "file".to_owned(),
            locator: format!("file://{path}"),
            display_name: path.to_owned(),
            properties: json!({"path": path, "language": language}),
        }
    }

    fn ecosystem_file_with_manifest(
        id: &str,
        path: &str,
        language: &str,
        manifest: &str,
    ) -> NodeRecord {
        let mut node = ecosystem_file(id, path, language);
        node.properties["manifest_path"] = json!(manifest);
        node
    }

    fn ecosystem_test_file_with_manifest(
        id: &str,
        path: &str,
        language: &str,
        manifest: &str,
    ) -> NodeRecord {
        let mut node = ecosystem_file_with_manifest(id, path, language, manifest);
        node.properties["test"] = json!(true);
        node
    }

    fn ecosystem_site(
        id: &str,
        source: &str,
        kind: &str,
        profile_id: &str,
        specifier: &str,
        target: &str,
        condition: serde_json::Value,
    ) -> SiteRecord {
        SiteRecord {
            id: id.to_owned(),
            source: source.to_owned(),
            kind: kind.to_owned(),
            specifier: Some(specifier.to_owned()),
            profile_id: profile_id.to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition,
            target_ids: vec![target.to_owned()],
            reason: None,
        }
    }

    #[test]
    fn go_indirect_requirements_are_not_unused() {
        let requirement = |path: &str, reason: Option<&str>| SiteRecord {
            reason: reason.map(str::to_owned),
            ..ecosystem_site(
                &format!("site:{path}"),
                "go:app",
                "module_requirement",
                "profile:go",
                path,
                &format!("go:{path}"),
                json!({}),
            )
        };
        let mut snapshot = ecosystem_graph(
            ecosystem_profile("profile:go", "go"),
            vec![ecosystem_package(
                "go:app",
                "example.com/app",
                "go.mod",
                "go",
            )],
            vec![
                requirement("example.net/direct", None),
                requirement("example.net/indirect", Some("go_indirect_requirement")),
            ],
            Vec::new(),
        );
        for path in ["example.net/direct", "example.net/indirect"] {
            snapshot.nodes.push(NodeRecord {
                id: format!("go:{path}"),
                kind: "external_system".to_owned(),
                locator: format!("gomod:{path}@v1.0.0"),
                display_name: path.to_owned(),
                properties: json!({"language": "go", "requested_module_path": path}),
            });
        }
        let manifest = ManifestIdentity {
            path: "go.mod".to_owned(),
            digest: "sha256:go".to_owned(),
            declared: BTreeSet::from([
                "example.net/direct".to_owned(),
                "example.net/indirect".to_owned(),
            ]),
            drifted: false,
        };
        let reasons = analyze_dependencies(&snapshot, &[manifest])
            .into_iter()
            .map(|finding| finding.reason)
            .collect::<Vec<_>>();
        assert_eq!(
            reasons,
            ["declared dependency has no graph usage edges: example.net/direct"]
        );
    }

    fn ecosystem_usage_edge(id: &str, source: &str, target: &str, profile_id: &str) -> EdgeRecord {
        EdgeRecord {
            id: id.to_owned(),
            site_id: None,
            source: source.to_owned(),
            target: target.to_owned(),
            kind: "imports".to_owned(),
            phase: "source".to_owned(),
            environment: "host".to_owned(),
            profile_id: profile_id.to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({}),
            generated: false,
        }
    }

    fn ecosystem_usage_edge_with_site(
        id: &str,
        site_id: &str,
        source: &str,
        target: &str,
        profile_id: &str,
    ) -> EdgeRecord {
        let mut edge = ecosystem_usage_edge(id, source, target, profile_id);
        edge.site_id = Some(site_id.to_owned());
        edge
    }

    fn ecosystem_graph(
        profile: ProfileRecord,
        nodes: Vec<NodeRecord>,
        sites: Vec<SiteRecord>,
        edges: Vec<EdgeRecord>,
    ) -> GraphSnapshot {
        GraphSnapshot {
            scan: empty_scan(),
            profiles: vec![profile],
            nodes,
            sites,
            edges,
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: depgraph_store::ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        }
    }

    #[test]
    fn issue_423_detects_unused_test_only_and_manifest_mismatch() {
        let snapshot = graph(
            vec![
                package("pkg:app", "app", "Cargo.toml"),
                package("pkg:unused", "unused-crate", "Cargo.toml"),
                package("pkg:serde", "serde", "Cargo.toml"),
                file("file:lib.rs", "src/lib.rs"),
                file("file:test.rs", "tests/unused.rs"),
            ],
            vec![
                dep_site("site:unused", "pkg:app", "unused-crate"),
                dep_site("site:serde", "pkg:app", "serde"),
            ],
            vec![usage_edge("file:test.rs", "pkg:serde")],
        );
        let manifests = [ManifestIdentity {
            path: "Cargo.toml".to_owned(),
            digest: "sha256:1".to_owned(),
            declared: BTreeSet::from(["unused-crate".to_owned(), "serde".to_owned()]),
            drifted: false,
        }];
        let findings = analyze_dependencies(&snapshot, &manifests);
        assert!(
            findings
                .iter()
                .all(|finding| finding.suppressions.is_empty())
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.kind == FindingKind::UnusedDependency
                    && finding.reason.contains("unused-crate"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.kind == FindingKind::TestOnlyDependency
                    && finding.reason.contains("serde"))
        );
    }

    #[test]
    fn issue_423_manifest_drift_degrades_to_indeterminate() {
        let snapshot = graph(
            vec![package("pkg:app", "app", "Cargo.toml")],
            vec![dep_site("site:left", "pkg:app", "left-pad")],
            Vec::new(),
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: "Cargo.toml".to_owned(),
                digest: "sha256:drift".to_owned(),
                declared: BTreeSet::from(["left-pad".to_owned()]),
                drifted: true,
            }],
        );
        let unused = findings
            .iter()
            .find(|finding| finding.kind == FindingKind::UnusedDependency)
            .expect("unused");
        assert_eq!(unused.confidence, Confidence::Indeterminate);
        assert!(
            unused
                .blockers
                .iter()
                .any(|blocker| blocker.kind == BlockerKind::ManifestDrift)
        );
    }

    #[test]
    fn issue_423_dependency_syntax_coverage_is_probable_without_a_hard_blocker() {
        let mut snapshot = graph(
            vec![
                package("pkg:app", "app", "Cargo.toml"),
                package("pkg:unused", "unused-crate", "Cargo.toml"),
            ],
            vec![dep_site("site:unused", "pkg:app", "unused-crate")],
            Vec::new(),
        );
        snapshot.profiles[0].coverage = Some(CoverageRecord {
            completeness: vec!["syntax-complete".to_owned()],
            ..CoverageRecord::default()
        });
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: "Cargo.toml".to_owned(),
                digest: "sha256:current".to_owned(),
                declared: BTreeSet::from(["unused-crate".to_owned()]),
                drifted: false,
            }],
        );
        let unused = findings
            .iter()
            .find(|finding| finding.kind == FindingKind::UnusedDependency)
            .expect("unused dependency");
        assert_eq!(unused.confidence, Confidence::Probable);
        assert!(unused.blockers.is_empty());
    }

    #[test]
    fn issue_423_dependency_analysis_is_bounded_and_cancellable() {
        let snapshot = graph(
            vec![package("pkg:app", "app", "Cargo.toml")],
            vec![dep_site("site:left", "pkg:app", "left-pad")],
            Vec::new(),
        );
        let manifests = [ManifestIdentity {
            path: "Cargo.toml".to_owned(),
            digest: "sha256:current".to_owned(),
            declared: BTreeSet::from(["left-pad".to_owned()]),
            drifted: false,
        }];
        assert_eq!(
            analyze_dependencies_cancellable(&snapshot, &manifests, usize::MAX, 0, || false),
            Err(HealthAnalysisError::ResourceExhausted)
        );
        assert_eq!(
            analyze_dependencies_cancellable(&snapshot, &manifests, usize::MAX, usize::MAX, || {
                true
            },),
            Err(HealthAnalysisError::Cancelled)
        );
    }

    #[test]
    fn issue_437_manifest_scope_index_is_stack_safe_for_deep_graphs() {
        let depth = 20_000;
        let mut nodes = Vec::with_capacity(depth);
        for index in 0..depth {
            // Reverse the IDs so the first BTreeMap root is the leaf. That
            // forces one traversal to materialize the complete hostile depth
            // instead of letting ascending roots populate one cached level at
            // a time.
            let id = depth - index - 1;
            let mut node = file(&format!("file:{id:05}"), &format!("src/{id:05}.rs"));
            if index == 0 {
                node.properties["manifest_path"] = json!("Cargo.toml");
            }
            nodes.push(node);
        }
        nodes.push(ecosystem_package(
            "pkg:app",
            "example.com/app",
            "Cargo.toml",
            "go",
        ));
        nodes.push(NodeRecord {
            id: "pkg:deep".to_owned(),
            kind: "module".to_owned(),
            locator: "go-package:example.net/deep/pkg".to_owned(),
            display_name: "example.net/deep/pkg".to_owned(),
            properties: json!({
                "language": "go",
                "module_path": "example.net/deep",
                "package_path": "example.net/deep/pkg",
                "package_name": "pkg"
            }),
        });
        let mut edges = Vec::with_capacity(depth - 1);
        for index in 0..(depth - 1) {
            edges.push(EdgeRecord {
                id: format!("edge:contains:{index}"),
                site_id: None,
                source: format!("file:{:05}", depth - index - 1),
                target: format!("file:{:05}", depth - index - 2),
                kind: if index == 0 { "contains" } else { "declares" }.to_owned(),
                phase: "source".to_owned(),
                environment: "host".to_owned(),
                profile_id: "rust:lib".to_owned(),
                resolution_status: "resolved".to_owned(),
                precision: "exact".to_owned(),
                condition: json!({}),
                generated: false,
            });
        }
        edges.push(usage_edge("file:00000", "pkg:deep"));
        let mut snapshot = graph(nodes, Vec::new(), edges);
        snapshot.sites.push(SiteRecord {
            id: "site:deep-module".to_owned(),
            source: "pkg:app".to_owned(),
            kind: "module_requirement".to_owned(),
            specifier: Some("example.net/deep".to_owned()),
            profile_id: "rust:lib".to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({}),
            target_ids: vec!["pkg:deep".to_owned()],
            reason: None,
        });
        let manifests = [ManifestIdentity {
            path: "Cargo.toml".to_owned(),
            digest: "sha256:deep-chain".to_owned(),
            declared: BTreeSet::from(["example.net/deep".to_owned()]),
            drifted: false,
        }];
        assert!(analyze_dependencies(&snapshot, &manifests).is_empty());
    }

    #[test]
    fn issue_437_ambiguous_parent_scope_propagates_fail_closed() {
        let profile_id = "profile:go-scope";
        let manifest_a = "a/go.mod";
        let manifest_b = "b/go.mod";
        let mut manifest_a_owner = ecosystem_file("scope:manifest-a", "a/manifest-owner.go", "go");
        manifest_a_owner.properties["manifest_path"] = json!(manifest_a);
        let mut manifest_b_owner = ecosystem_file("scope:manifest-b", "b/manifest-owner.go", "go");
        manifest_b_owner.properties["manifest_path"] = json!(manifest_b);
        let dependency = NodeRecord {
            id: "go:dependency".to_owned(),
            kind: "module".to_owned(),
            locator: "go-package:example.net/dependency/pkg".to_owned(),
            display_name: "example.net/dependency/pkg".to_owned(),
            properties: json!({
                "language": "go",
                "module_path": "example.net/dependency",
                "package_path": "example.net/dependency/pkg",
                "package_name": "pkg"
            }),
        };
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app", "example.com/app", manifest_a, "go"),
                dependency,
                ecosystem_file("scope:a", "shared/a.go", "go"),
                ecosystem_file("scope:b", "shared/b.go", "go"),
                ecosystem_file("scope:c", "shared/c.go", "go"),
                manifest_a_owner,
                manifest_b_owner,
            ],
            vec![ecosystem_site(
                "site:dependency",
                "go:app",
                "module_requirement",
                profile_id,
                "example.net/dependency",
                "go:dependency",
                json!({}),
            )],
            vec![
                structural_edge("edge:b-a", "scope:b", "scope:a", "contains"),
                structural_edge("edge:c-a", "scope:c", "scope:a", "contains"),
                structural_edge(
                    "edge:manifest-a-b",
                    "scope:manifest-a",
                    "scope:b",
                    "contains",
                ),
                structural_edge(
                    "edge:manifest-b-b",
                    "scope:manifest-b",
                    "scope:b",
                    "contains",
                ),
                structural_edge(
                    "edge:manifest-a-c",
                    "scope:manifest-a",
                    "scope:c",
                    "contains",
                ),
                ecosystem_usage_edge("edge:ambiguous-use", "scope:a", "go:dependency", profile_id),
            ],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest_a.to_owned(),
                digest: "sha256:scope-a".to_owned(),
                declared: BTreeSet::from(["example.net/dependency".to_owned()]),
                drifted: false,
            }],
        );
        let finding = findings
            .iter()
            .find(|finding| {
                finding.kind == FindingKind::UnusedDependency
                    && finding
                        .evidence
                        .iter()
                        .any(|evidence| evidence.owner_id == "site:dependency")
            })
            .expect("ambiguous owner remains visible");
        assert_eq!(finding.confidence, crate::health::Confidence::Indeterminate);
        assert!(finding.blockers.iter().any(|blocker| {
            blocker.kind == BlockerKind::IncompleteCoverage
                && blocker.detail.contains("missing or ambiguous")
        }));
    }

    #[test]
    fn issue_437_unknown_parent_scope_does_not_hide_usage() {
        let profile_id = "profile:go-scope";
        let manifest = "app/go.mod";
        let dependency = NodeRecord {
            id: "go:unknown-parent-dependency".to_owned(),
            kind: "module".to_owned(),
            locator: "go-package:example.net/unknown-parent/pkg".to_owned(),
            display_name: "example.net/unknown-parent/pkg".to_owned(),
            properties: json!({
                "language": "go",
                "module_path": "example.net/unknown-parent",
                "package_path": "example.net/unknown-parent/pkg",
                "package_name": "pkg"
            }),
        };
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:unknown-parent-app", "example.com/app", manifest, "go"),
                dependency,
                ecosystem_file("scope:owner", "shared/owner.go", "go"),
                ecosystem_file_with_manifest("scope:known", "shared/known.go", "go", manifest),
                ecosystem_file("scope:unknown", "shared/unknown.go", "go"),
            ],
            vec![ecosystem_site(
                "site:unknown-parent-dependency",
                "go:unknown-parent-app",
                "module_requirement",
                profile_id,
                "example.net/unknown-parent",
                "go:unknown-parent-dependency",
                json!({}),
            )],
            vec![
                structural_edge("edge:known-owner", "scope:known", "scope:owner", "contains"),
                structural_edge(
                    "edge:unknown-owner",
                    "scope:unknown",
                    "scope:owner",
                    "contains",
                ),
                ecosystem_usage_edge(
                    "edge:unknown-parent-use",
                    "scope:owner",
                    "go:unknown-parent-dependency",
                    profile_id,
                ),
            ],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:unknown-parent".to_owned(),
                declared: BTreeSet::from(["example.net/unknown-parent".to_owned()]),
                drifted: false,
            }],
        );
        let finding = findings
            .iter()
            .find(|finding| {
                finding.kind == FindingKind::UnusedDependency
                    && finding
                        .evidence
                        .iter()
                        .any(|evidence| evidence.owner_id == "site:unknown-parent-dependency")
            })
            .expect("unknown parent owner remains visible");
        assert_eq!(finding.confidence, crate::health::Confidence::Indeterminate);
        assert!(finding.blockers.iter().any(|blocker| {
            blocker.kind == BlockerKind::IncompleteCoverage
                && blocker.detail.contains("missing or ambiguous")
        }));
    }

    #[test]
    fn issue_437_structural_cycle_scope_propagates_fail_closed() {
        let profile_id = "profile:go-scope";
        let manifest = "a/go.mod";
        let mut manifest_owner = ecosystem_file("cycle:manifest", "a/manifest-owner.go", "go");
        manifest_owner.properties["manifest_path"] = json!(manifest);
        let dependency = NodeRecord {
            id: "go:cycle-dependency".to_owned(),
            kind: "module".to_owned(),
            locator: "go-package:example.net/cycle/pkg".to_owned(),
            display_name: "example.net/cycle/pkg".to_owned(),
            properties: json!({
                "language": "go",
                "module_path": "example.net/cycle",
                "package_path": "example.net/cycle/pkg",
                "package_name": "pkg"
            }),
        };
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:cycle-app", "example.com/app", manifest, "go"),
                dependency,
                ecosystem_file("cycle:a", "shared/a.go", "go"),
                ecosystem_file("cycle:b", "shared/b.go", "go"),
                manifest_owner,
            ],
            vec![ecosystem_site(
                "site:cycle-dependency",
                "go:cycle-app",
                "module_requirement",
                profile_id,
                "example.net/cycle",
                "go:cycle-dependency",
                json!({}),
            )],
            vec![
                structural_edge("edge:cycle-a-b", "cycle:a", "cycle:b", "declares"),
                structural_edge("edge:cycle-b-a", "cycle:b", "cycle:a", "declares"),
                structural_edge(
                    "edge:manifest-cycle-b",
                    "cycle:manifest",
                    "cycle:b",
                    "contains",
                ),
                ecosystem_usage_edge(
                    "edge:cycle-use",
                    "cycle:a",
                    "go:cycle-dependency",
                    profile_id,
                ),
            ],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:cycle-scope".to_owned(),
                declared: BTreeSet::from(["example.net/cycle".to_owned()]),
                drifted: false,
            }],
        );
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding
                    .evidence
                    .iter()
                    .any(|evidence| evidence.owner_id == "site:cycle-dependency")
        }));
    }

    #[test]
    fn issue_423_duplicate_dependency_sites_merge_into_one_stable_finding() {
        let snapshot = graph(
            vec![
                package("pkg:app", "app", "Cargo.toml"),
                package("pkg:left-pad", "left-pad", "Cargo.toml"),
            ],
            vec![
                dep_site("site:left-a", "pkg:app", "left-pad"),
                dep_site("site:left-b", "pkg:app", "left-pad"),
            ],
            Vec::new(),
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: "Cargo.toml".to_owned(),
                digest: "sha256:current".to_owned(),
                declared: BTreeSet::from(["left-pad".to_owned()]),
                drifted: false,
            }],
        );
        let unused = findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::UnusedDependency)
            .collect::<Vec<_>>();
        assert_eq!(unused.len(), 1);
        assert_eq!(unused[0].evidence.len(), 2);
        assert_eq!(unused[0].evidence[0].owner_id, "site:left-a");
        assert_eq!(unused[0].evidence[1].owner_id, "site:left-b");
    }

    #[test]
    fn issue_437_go_dependency_findings_cover_unused_test_only_and_manifest_mismatch() {
        let profile_id = "profile:go-health";
        let manifest = "app/go.mod";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app", "example.com/app", manifest, "go"),
                ecosystem_package("go:unused", "example.com/unused", manifest, "go"),
                ecosystem_package("go:test-only", "example.com/test-only", manifest, "go"),
                ecosystem_package("go:mismatch", "example.com/mismatch", manifest, "go"),
                ecosystem_test_file_with_manifest(
                    "go:test",
                    "app/internal/consumer_test.go",
                    "go",
                    manifest,
                ),
                ecosystem_file_with_manifest("go:main", "app/cmd/main.go", "go", manifest),
            ],
            vec![
                ecosystem_site(
                    "site:go-unused",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.com/unused",
                    "go:unused",
                    json!({}),
                ),
                ecosystem_site(
                    "site:go-test-only",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.com/test-only",
                    "go:test-only",
                    json!({}),
                ),
                ecosystem_site(
                    "site:go-mismatch",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.com/mismatch",
                    "go:mismatch",
                    json!({}),
                ),
            ],
            vec![
                ecosystem_usage_edge("edge:go-test-only", "go:test", "go:test-only", profile_id),
                ecosystem_usage_edge("edge:go-mismatch", "go:main", "go:mismatch", profile_id),
            ],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:go-health".to_owned(),
                declared: BTreeSet::from([
                    "example.com/unused".to_owned(),
                    "example.com/test-only".to_owned(),
                ]),
                drifted: false,
            }],
        );

        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding.reason.contains("example.com/unused")
        }));
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::TestOnlyDependency
                && finding.reason.contains("example.com/test-only")
        }));
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::ManifestMismatch
                && finding.reason.contains("example.com/mismatch")
        }));
        assert!(!findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding.reason.contains("example.com/mismatch")
        }));
    }

    #[test]
    fn issue_437_go_module_dependency_matches_an_imported_subpackage() {
        let profile_id = "profile:go-module-prefix";
        let manifest = "app/go.mod";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app", "example.com/app", manifest, "go"),
                NodeRecord {
                    id: "go:external-package".to_owned(),
                    kind: "module".to_owned(),
                    locator: "go-package:example.net/external/pkg".to_owned(),
                    display_name: "example.net/external/pkg".to_owned(),
                    properties: json!({
                        "language": "go",
                        "module_path": "example.net/external",
                        "package_path": "example.net/external/pkg",
                        "package_name": "pkg",
                        "relative_dir": "pkg"
                    }),
                },
                NodeRecord {
                    id: "go:similar-requirement".to_owned(),
                    kind: "external_system".to_owned(),
                    locator: "gomod:example.net/extern".to_owned(),
                    display_name: "example.net/extern".to_owned(),
                    properties: json!({
                        "ecosystem": "go",
                        "external": true,
                        "module_path": "example.net/extern"
                    }),
                },
                NodeRecord {
                    id: "go:externalized-package".to_owned(),
                    kind: "module".to_owned(),
                    locator: "go-package:example.net/externalized/pkg".to_owned(),
                    display_name: "example.net/externalized/pkg".to_owned(),
                    properties: json!({
                        "language": "go",
                        "module_path": "example.net/externalized",
                        "package_path": "example.net/externalized/pkg",
                        "package_name": "pkg",
                        "relative_dir": "pkg"
                    }),
                },
                ecosystem_file_with_manifest("go:main", "app/main.go", "go", manifest),
            ],
            vec![
                ecosystem_site(
                    "site:go-module",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.net/external",
                    "go:external-package",
                    json!({}),
                ),
                ecosystem_site(
                    "site:go-similar-prefix",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.net/extern",
                    "go:similar-requirement",
                    json!({}),
                ),
            ],
            vec![
                ecosystem_usage_edge(
                    "edge:go-module-import",
                    "go:main",
                    "go:external-package",
                    profile_id,
                ),
                ecosystem_usage_edge(
                    "edge:go-similar-import",
                    "go:main",
                    "go:externalized-package",
                    profile_id,
                ),
            ],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:go-module-prefix".to_owned(),
                declared: BTreeSet::from([
                    "example.net/external".to_owned(),
                    "example.net/extern".to_owned(),
                ]),
                drifted: false,
            }],
        );
        assert!(!findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding.reason.contains("example.net/external")
        }));
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding.reason.contains("example.net/extern")
        }));
    }

    #[test]
    fn issue_437_go_requirement_does_not_match_direct_replacement_target_import() {
        let profile_id = "profile:go-replacement";
        let manifest = "app/go.mod";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app", "example.com/app", manifest, "go"),
                NodeRecord {
                    id: "go:replacement-requirement".to_owned(),
                    kind: "external_system".to_owned(),
                    locator: "gomod:example.com/original".to_owned(),
                    display_name: "example.net/replacement".to_owned(),
                    properties: json!({
                        "ecosystem": "go",
                        "external": true,
                        "module_path": "example.net/replacement",
                        "requested_module_path": "example.com/original",
                        "replace_path": "example.net/replacement"
                    }),
                },
                NodeRecord {
                    id: "go:replacement-package".to_owned(),
                    kind: "module".to_owned(),
                    locator: "go-package:example.net/replacement/pkg".to_owned(),
                    display_name: "example.net/replacement/pkg".to_owned(),
                    properties: json!({
                        "language": "go",
                        "module_path": "example.net/replacement",
                        "package_path": "example.net/replacement/pkg",
                        "package_name": "pkg"
                    }),
                },
                ecosystem_file_with_manifest("go:main", "app/main.go", "go", manifest),
            ],
            vec![
                ecosystem_site(
                    "site:go-replacement",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.com/original",
                    "go:replacement-requirement",
                    json!({}),
                ),
                ecosystem_site(
                    "site:go-replacement-import",
                    "go:main",
                    "import",
                    profile_id,
                    "example.net/replacement/pkg",
                    "go:replacement-package",
                    json!({}),
                ),
            ],
            vec![ecosystem_usage_edge_with_site(
                "edge:go-replacement-import",
                "site:go-replacement-import",
                "go:main",
                "go:replacement-package",
                profile_id,
            )],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:go-replacement".to_owned(),
                declared: BTreeSet::from(["example.com/original".to_owned()]),
                drifted: false,
            }],
        );
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding.reason.contains("example.com/original")
        }));
    }

    #[test]
    fn issue_437_go_requirement_matches_requested_import_through_replacement() {
        let profile_id = "profile:go-replacement-requested";
        let manifest = "app/go.mod";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app", "example.com/app", manifest, "go"),
                NodeRecord {
                    id: "go:replacement-requirement".to_owned(),
                    kind: "external_system".to_owned(),
                    locator: "gomod:example.com/original".to_owned(),
                    display_name: "example.net/replacement".to_owned(),
                    properties: json!({
                        "ecosystem": "go",
                        "external": true,
                        "module_path": "example.net/replacement",
                        "requested_module_path": "example.com/original",
                        "replace_path": "example.net/replacement"
                    }),
                },
                NodeRecord {
                    id: "go:replacement-package".to_owned(),
                    kind: "module".to_owned(),
                    locator: "go-package:example.net/replacement/pkg".to_owned(),
                    display_name: "example.net/replacement/pkg".to_owned(),
                    properties: json!({
                        "language": "go",
                        "module_path": "example.net/replacement",
                        "package_path": "example.net/replacement/pkg",
                        "package_name": "pkg"
                    }),
                },
                ecosystem_file_with_manifest("go:main", "app/main.go", "go", manifest),
            ],
            vec![
                ecosystem_site(
                    "site:go-replacement",
                    "go:app",
                    "module_requirement",
                    profile_id,
                    "example.com/original",
                    "go:replacement-requirement",
                    json!({}),
                ),
                ecosystem_site(
                    "site:go-replacement-import",
                    "go:main",
                    "import",
                    profile_id,
                    "example.com/original/pkg",
                    "go:replacement-package",
                    json!({}),
                ),
            ],
            vec![ecosystem_usage_edge_with_site(
                "edge:go-replacement-import",
                "site:go-replacement-import",
                "go:main",
                "go:replacement-package",
                profile_id,
            )],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:go-replacement-requested".to_owned(),
                declared: BTreeSet::from(["example.com/original".to_owned()]),
                drifted: false,
            }],
        );
        assert!(!findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding.reason.contains("example.com/original")
        }));
    }

    #[test]
    fn issue_437_go_dependency_usage_is_scoped_to_its_manifest() {
        let profile_id = "profile:go-multi-module";
        let manifest_a = "app-a/go.mod";
        let manifest_b = "app-b/go.mod";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app-a", "example.com/app-a", manifest_a, "go"),
                ecosystem_package("go:app-b", "example.com/app-b", manifest_b, "go"),
                NodeRecord {
                    id: "go:shared-package".to_owned(),
                    kind: "module".to_owned(),
                    locator: "go-package:example.net/shared/pkg".to_owned(),
                    display_name: "example.net/shared/pkg".to_owned(),
                    properties: json!({
                        "language": "go",
                        "module_path": "example.net/shared",
                        "package_path": "example.net/shared/pkg",
                        "package_name": "pkg"
                    }),
                },
                ecosystem_file_with_manifest("go:a-main", "app-a/main.go", "go", manifest_a),
                ecosystem_file_with_manifest("go:b-main", "app-b/main.go", "go", manifest_b),
            ],
            vec![
                ecosystem_site(
                    "site:go-a-shared",
                    "go:app-a",
                    "module_requirement",
                    profile_id,
                    "example.net/shared",
                    "go:shared-package",
                    json!({}),
                ),
                ecosystem_site(
                    "site:go-b-shared",
                    "go:app-b",
                    "module_requirement",
                    profile_id,
                    "example.net/shared",
                    "go:shared-package",
                    json!({}),
                ),
            ],
            vec![ecosystem_usage_edge(
                "edge:go-b-shared-import",
                "go:b-main",
                "go:shared-package",
                profile_id,
            )],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[
                ManifestIdentity {
                    path: manifest_a.to_owned(),
                    digest: "sha256:go-a".to_owned(),
                    declared: BTreeSet::from(["example.net/shared".to_owned()]),
                    drifted: false,
                },
                ManifestIdentity {
                    path: manifest_b.to_owned(),
                    digest: "sha256:go-b".to_owned(),
                    declared: BTreeSet::from(["example.net/shared".to_owned()]),
                    drifted: false,
                },
            ],
        );
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding
                    .evidence
                    .iter()
                    .any(|evidence| evidence.owner_id == "site:go-a-shared")
        }));
        assert!(!findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency
                && finding
                    .evidence
                    .iter()
                    .any(|evidence| evidence.owner_id == "site:go-b-shared")
        }));
    }

    #[test]
    fn issue_437_invalid_manifest_scope_does_not_mix_go_usage() {
        let profile_id = "profile:go-invalid-manifest";
        let manifest = "/checkout/app/go.mod";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "go"),
            vec![
                ecosystem_package("go:app", "example.com/app", manifest, "go"),
                ecosystem_package("go:external", "example.net/external", manifest, "go"),
                ecosystem_file_with_manifest("go:main", "app/main.go", "go", manifest),
            ],
            vec![ecosystem_site(
                "site:go-external",
                "go:app",
                "module_requirement",
                profile_id,
                "example.net/external",
                "go:external",
                json!({}),
            )],
            vec![ecosystem_usage_edge(
                "edge:go-external-import",
                "go:main",
                "go:external",
                profile_id,
            )],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:go-invalid-manifest".to_owned(),
                declared: BTreeSet::from(["example.net/external".to_owned()]),
                drifted: false,
            }],
        );
        let finding = findings
            .iter()
            .find(|finding| {
                finding.kind == FindingKind::UnusedDependency
                    && finding.reason.contains("example.net/external")
            })
            .expect("invalid manifest scope remains visible");
        assert_eq!(finding.confidence, crate::health::Confidence::Indeterminate);
        assert!(finding.blockers.iter().any(|blocker| {
            blocker.kind == BlockerKind::IncompleteCoverage
                && blocker.detail.contains("missing or ambiguous")
        }));
    }

    #[test]
    fn issue_437_web_dependency_findings_cover_unused_test_only_and_manifest_mismatch() {
        let profile_id = "profile:web-health";
        let manifest = "apps/web/package.json";
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "web"),
            vec![
                ecosystem_package("web:app", "@fixture/web", manifest, "web"),
                ecosystem_package("web:unused", "unused-web", manifest, "web"),
                ecosystem_package("web:test-only", "test-only-web", manifest, "web"),
                ecosystem_package("web:mismatch", "mismatch-web", manifest, "web"),
                ecosystem_file("web:test", "apps/web/src/consumer.test.ts", "typescript"),
                ecosystem_file("web:main", "apps/web/src/main.ts", "typescript"),
            ],
            vec![
                ecosystem_site(
                    "site:web-unused",
                    "web:app",
                    "package_dependency",
                    profile_id,
                    "unused-web",
                    "web:unused",
                    json!({}),
                ),
                ecosystem_site(
                    "site:web-test-only",
                    "web:app",
                    "package_dependency",
                    profile_id,
                    "test-only-web",
                    "web:test-only",
                    json!({}),
                ),
                ecosystem_site(
                    "site:web-mismatch",
                    "web:app",
                    "package_dependency",
                    profile_id,
                    "mismatch-web",
                    "web:mismatch",
                    json!({}),
                ),
            ],
            vec![
                ecosystem_usage_edge(
                    "edge:web-test-only",
                    "web:test",
                    "web:test-only",
                    profile_id,
                ),
                ecosystem_usage_edge("edge:web-mismatch", "web:main", "web:mismatch", profile_id),
            ],
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:web-health".to_owned(),
                declared: BTreeSet::from(["unused-web".to_owned(), "test-only-web".to_owned()]),
                drifted: false,
            }],
        );

        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency && finding.reason.contains("unused-web")
        }));
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::TestOnlyDependency
                && finding.reason.contains("test-only-web")
        }));
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::ManifestMismatch && finding.reason.contains("mismatch-web")
        }));
        assert!(!findings.iter().any(|finding| {
            finding.kind == FindingKind::UnusedDependency && finding.reason.contains("mismatch-web")
        }));
    }

    #[test]
    fn issue_718_alias_usage_counts_for_the_name_that_the_import_means() {
        let profile_id = "profile:web-alias";
        let manifest = "package.json";
        let site = |kind: &str, source: &str, specifier: &str, target: &str| {
            let id = format!("{kind}:{source}:{specifier}");
            ecosystem_site(&id, source, kind, profile_id, specifier, target, json!({}))
        };
        let declare =
            |name: &str, target: &str| site("package_dependency", "web:app", name, target);
        let installed = |id: &str, name: &str| {
            let mut node = ecosystem_package(id, name, manifest, "web");
            node.kind = "external_system".to_owned();
            node.properties["package_manager"] = json!("pnpm");
            node
        };
        let mut sites = vec![
            // The installed package has its own name, whatever it is declared as.
            declare("old-lib", "web:lib@1"),
            declare("lib", "web:lib@2"),
            declare("core", "web:other-core"),
            declare("core-next", "web:other-core"),
            declare("other-core", "web:other-core"),
            declare("test-tool", "web:tool"),
            declare("unused-util", "web:util"),
            declare("hash-a", "web:hash"),
            declare("shared", "web:shared@2"),
            // Another package declares the same name for development only.
            declare("shared-dev", "web:devkit"),
            declare("called", "web:other-called"),
            declare("other-called", "web:other-called"),
        ];
        let mut edges = vec![ecosystem_usage_edge(
            "edge:without-a-site",
            "web:main",
            "web:other-called",
            profile_id,
        )];
        for (kind, source, specifier, target) in [
            ("import", "web:main", "old-lib", "web:lib@1"),
            (
                "dynamic_import",
                "web:main",
                "core-next/plugin",
                "web:other-core",
            ),
            ("import", "web:test", "test-tool", "web:tool"),
            // Nothing declares `util`, so this import uses no dependency.
            ("import", "web:main", "util", "web:util"),
            // `imports` in package.json can lead to any name of the package.
            ("import", "web:main", "#hash", "web:hash"),
            // `devDependencies` declare these, which only the lockfile shows.
            ("import", "web:main", "lib-dev", "web:lib@1"),
            ("import", "web:main", "shared-dev/plugin", "web:shared@1"),
        ] {
            let mut usage = site(kind, source, specifier, target);
            if specifier.contains("-dev") || specifier.starts_with('#') {
                usage.reason = Some(
                    "package_instance_from_lockfile_importer,external_package_files_unavailable"
                        .to_owned(),
                );
            }
            let id = format!("edge:{}", usage.id);
            edges.push(ecosystem_usage_edge_with_site(
                &id, &usage.id, source, target, profile_id,
            ));
            sites.push(usage);
        }
        let snapshot = ecosystem_graph(
            ecosystem_profile(profile_id, "web"),
            vec![
                ecosystem_package("web:app", "app", manifest, "web"),
                installed("web:lib@1", "lib"),
                installed("web:lib@2", "lib"),
                installed("web:other-core", "other-core"),
                installed("web:other-called", "other-called"),
                installed("web:tool", "tool"),
                installed("web:util", "util"),
                installed("web:hash", "hash"),
                installed("web:shared@1", "shared"),
                installed("web:devkit", "devkit"),
                installed("web:shared@2", "shared"),
                ecosystem_file("web:main", "src/main.ts", "typescript"),
                ecosystem_file("web:test", "src/main.test.ts", "typescript"),
            ],
            sites,
            edges,
        );
        let findings = analyze_dependencies(
            &snapshot,
            &[ManifestIdentity {
                path: manifest.to_owned(),
                digest: "sha256:web-alias".to_owned(),
                declared: [
                    "old-lib",
                    "lib",
                    "core",
                    "core-next",
                    "other-core",
                    "test-tool",
                    "unused-util",
                    "hash-a",
                    "shared",
                    "shared-dev",
                    "called",
                    "other-called",
                ]
                .map(str::to_owned)
                .into(),
                drifted: false,
            }],
        );
        let reasons: BTreeSet<_> = findings
            .iter()
            .map(|finding| finding.reason.as_str())
            .collect();
        assert_eq!(
            reasons,
            BTreeSet::from([
                "declared dependency has no graph usage edges: core",
                "declared dependency has no graph usage edges: lib",
                "declared dependency has no graph usage edges: other-core",
                "declared dependency has no graph usage edges: shared",
                "declared dependency has no graph usage edges: shared-dev",
                "declared dependency has no graph usage edges: unused-util",
                "production dependency is only referenced from test code: test-tool",
            ])
        );
    }

    #[test]
    fn issue_805_cargo_dependency_is_used_through_its_target_hir_name_or_macro_path() {
        let external = |id: &str, properties: serde_json::Value| {
            let mut node = file(id, "");
            node.kind = "external_system".to_owned();
            node.properties = properties;
            node
        };
        let mut unknown = external("unknown", json!({"language": "rust"}));
        unknown.kind = "unknown_target".to_owned();
        let mut nodes = vec![
            package("app", "app", "Cargo.toml"),
            file("lib", "src/lib.rs"),
            file("test", "tests/test.rs"),
            external(
                "hir",
                json!({"ecosystem": "cargo", "external_name": "hir-only"}),
            ),
            external(
                "path-call",
                json!({"ecosystem": "cargo", "external_name": "called",
                       "target_kind": "call", "specifier": "called::run"}),
            ),
            external(
                "method-call",
                json!({"ecosystem": "cargo", "external_name": "idle",
                       "target_kind": "call", "specifier": "idle"}),
            ),
            external("npm", json!({"name": "idle"})),
            unknown,
        ];
        let mut sites = Vec::new();
        for name in [
            "imported",
            "hir-only",
            "called",
            "macro-only",
            "gen",
            "test-only",
            "idle",
        ] {
            // A renamed dependency resolves to the package under its own name.
            let target = format!("cargo:package-of-{name}");
            nodes.push(external(&target, json!({"ecosystem": "cargo"})));
            sites.push(ecosystem_site(
                name,
                "app",
                "cargo_dependency",
                "rust:lib",
                name,
                &target,
                json!({}),
            ));
        }
        // The crates of the workspace keep their usage in tests apart.
        nodes.push(package("local", "local", "local/Cargo.toml"));
        sites.push(dep_site("local", "app", "local"));
        sites.last_mut().unwrap().target_ids = vec!["local".to_owned()];
        for (id, kind, specifier) in [
            ("bang", "macro_expansion", "::macro_only::log!"),
            ("raw", "macro_expansion", "r#gen::make!"),
            ("bare", "proc_macro_expansion", "idle"),
            ("local-macro", "macro_expansion", "local::check!"),
        ] {
            sites.push(ecosystem_site(
                id,
                "lib",
                kind,
                "rust:lib",
                specifier,
                "unknown",
                json!({}),
            ));
        }
        let mut edges = vec![
            usage_edge("lib", "cargo:package-of-imported"),
            usage_edge("lib", "hir"),
            usage_edge("lib", "path-call"),
            usage_edge("lib", "method-call"),
            usage_edge("lib", "npm"),
            usage_edge("test", "cargo:package-of-test-only"),
            usage_edge("test", "local"),
        ];
        for id in ["bang", "raw", "bare", "local-macro"] {
            let mut expands = ecosystem_usage_edge_with_site(id, id, "lib", "unknown", "rust:lib");
            expands.kind = "expands".to_owned();
            edges.push(expands);
        }
        let snapshot = graph(nodes, sites, edges);
        for snapshot in [&snapshot, &project_snapshot(&snapshot, 500)] {
            let findings: BTreeSet<_> = analyze_dependencies(snapshot, &[])
                .into_iter()
                .map(|finding| (finding.kind, finding.reason))
                .collect();
            assert_eq!(
                findings,
                BTreeSet::from([
                    (
                        FindingKind::UnusedDependency,
                        "declared dependency has no graph usage edges: idle".to_owned()
                    ),
                    (
                        FindingKind::TestOnlyDependency,
                        "production dependency is only referenced from test code: local".to_owned()
                    ),
                ])
            );
        }
    }

    #[test]
    fn issue_805_projection_loads_one_usage_of_an_external_crate() {
        let mut unknown = file("unknown", "");
        unknown.kind = "unknown_target".to_owned();
        let external = |id: &str, name: Option<&str>| {
            let mut node = file(id, "");
            node.kind = "external_system".to_owned();
            node.properties = json!({"ecosystem": "cargo", "external_name": name});
            node
        };
        let mut nodes = vec![
            package("app", "app", "Cargo.toml"),
            unknown,
            external("cargo:serde", None),
            external("hir:Serialize", Some("serde")),
            external("hir:Deserialize", Some("serde")),
            external("hir:bare-call", Some("serde")),
        ];
        for (key, value) in [("target_kind", "call"), ("specifier", "serde")] {
            nodes.last_mut().unwrap().properties[key] = json!(value);
        }
        let mut declaration = dep_site("serde", "app", "serde");
        declaration.target_ids = vec!["cargo:serde".to_owned()];
        let mut without_edge = dep_site("macro:", "app", "serde::Serialize");
        without_edge.kind = "macro_expansion".to_owned();
        let mut sites = vec![declaration, without_edge];
        let mut bare_call = usage_edge("app", "hir:bare-call");
        bare_call.id = "bare-call".to_owned();
        let mut edges = vec![bare_call];
        for index in 0..500 {
            let source = format!("file:{index}");
            // The first rows lack their source node, as in an unfinished scan.
            if index > 0 {
                nodes.push(file(&source, &format!("src/{index}.rs")));
            }
            let mut expansion = dep_site(&format!("macro:{index}"), &source, "serde::Serialize");
            expansion.kind = "macro_expansion".to_owned();
            expansion.target_ids = vec!["unknown".to_owned()];
            let mut expands = usage_edge(&source, "unknown");
            expands.id = format!("expands:{index}");
            expands.site_id = Some(expansion.id.clone());
            sites.push(expansion);
            edges.push(expands);
            for target in ["cargo:serde", "hir:Serialize", "hir:Deserialize"] {
                let mut edge = usage_edge(&source, target);
                edge.id = format!("{target}:{index}");
                edges.push(edge);
            }
        }
        let snapshot = graph(nodes, sites, edges);
        let projected = project_snapshot(&snapshot, 100);
        assert_eq!(projected.edges.len(), 3);
        assert!(
            projected
                .edges
                .iter()
                .all(|edge| edge.source != "file:0" && edge.target != "hir:bare-call")
        );
        assert_eq!(super::analyze_dependencies(&projected, &[]), []);
    }

    #[test]
    fn a_projection_does_not_count_a_macro_of_another_crate_as_usage() {
        let mut external = file("cargo:serde", "");
        external.kind = "external_system".to_owned();
        external.properties = json!({"ecosystem": "cargo"});
        let nodes = vec![
            package("app", "app", "Cargo.toml"),
            file("source", "src/lib.rs"),
            external,
        ];
        let mut declaration = dep_site("serde", "app", "serde");
        declaration.target_ids = vec!["cargo:serde".to_owned()];
        let mut expansion = dep_site("macro", "source", "other::check");
        expansion.kind = "macro_expansion".to_owned();
        expansion.target_ids = vec!["cargo:serde".to_owned()];
        let mut expands = usage_edge("source", "cargo:serde");
        expands.site_id = Some(expansion.id.clone());
        let mut snapshot = graph(nodes, vec![declaration, expansion], vec![expands]);
        for (path, findings) in [("::other::check", 1), ("check", 0)] {
            snapshot.sites[1].specifier = Some(path.to_owned());
            for snapshot in [&snapshot, &project_snapshot(&snapshot, 100)] {
                let found = super::analyze_dependencies(snapshot, &[]);
                assert_eq!(found.len(), findings, "{path}: {found:?}");
            }
        }
    }

    #[test]
    fn a_python_manifest_without_declarations_is_projected_beside_other_nodes_of_its_file() {
        let file = |id: &str, path: &str, language: &str| {
            let mut node = ecosystem_file(id, path, language);
            node.properties["content_hash"] = json!("sha256:a");
            node
        };
        let snapshot = ecosystem_graph(
            ecosystem_profile("python", "python"),
            vec![
                file("a-web", "docs/requirements.txt", "web"),
                file("b-python", "docs/requirements.txt", "python"),
                file("c-python", "docs/requirements.txt", "python"),
                file("notes", "requirements/notes.txt", "python"),
                file("web", "requirements.txt", "web"),
            ],
            Vec::new(),
            Vec::new(),
        );
        let projected = project_snapshot(&snapshot, 500);
        let ids = projected.nodes.iter().map(|node| node.id.as_str());
        assert_eq!(ids.collect::<Vec<_>>(), ["a-web", "b-python"]);
        for snapshot in [&snapshot, &projected] {
            let manifests = snapshot
                .nodes
                .iter()
                .filter_map(crate::health::python_manifest::scanned_manifest_path);
            assert_eq!(
                manifests.collect::<BTreeSet<_>>(),
                BTreeSet::from(["docs/requirements.txt"])
            );
        }
    }

    #[test]
    fn issue_829_python_declarations_belong_to_the_manifest_in_their_evidence() {
        let mut project = ecosystem_file("project", ".", "python");
        project.kind = "package_instance".to_owned();
        let distribution = |id: &str| {
            let mut node = ecosystem_file(id, "", "python");
            node.kind = "external_system".to_owned();
            node.properties = json!({"language": "python", "ecosystem": "pypi"});
            node
        };
        let mut manifest_file = ecosystem_file("manifest", "pyproject.toml", "python");
        manifest_file.properties["content_hash"] = json!("sha256:a");
        let mut without_declarations =
            ecosystem_file("without-declarations", "docs/requirements.txt", "python");
        without_declarations.properties["content_hash"] = json!("sha256:b");
        let declarations = [
            ("used", "Used_Lib", "pypi:used-lib", "pyproject.toml"),
            ("idle", "idle", "pypi:idle", "pyproject.toml"),
            ("gone", "gone", "pypi:gone", "pyproject.toml"),
            ("checker", "checker", "pypi:checker", "pyproject.toml"),
            ("runner", "runner", "pypi:runner", "requirements-dev.txt"),
        ];
        let mut snapshot = ecosystem_graph(
            ecosystem_profile("python", "python"),
            vec![
                project,
                manifest_file,
                without_declarations,
                distribution("pypi:used-lib"),
                distribution("pypi:idle"),
                distribution("pypi:gone"),
                distribution("pypi:checker"),
                distribution("pypi:runner"),
                ecosystem_package("npm:idle", "idle", "node_modules/idle/package.json", "web"),
                ecosystem_file("main", "src/main.py", "python"),
                ecosystem_file("test", "tests/test_main.py", "python"),
            ],
            declarations
                .iter()
                .map(|(id, specifier, target, _)| {
                    ecosystem_site(
                        id,
                        "project",
                        "package_dependency",
                        "python",
                        specifier,
                        target,
                        json!({}),
                    )
                })
                .collect(),
            vec![
                ecosystem_usage_edge("used", "main", "pypi:used-lib", "python"),
                ecosystem_usage_edge("gone", "main", "pypi:gone", "python"),
                ecosystem_usage_edge("checker", "test", "pypi:checker", "python"),
                ecosystem_usage_edge("runner", "test", "pypi:runner", "python"),
                ecosystem_usage_edge("npm", "main", "npm:idle", "python"),
            ],
        );
        snapshot.evidence = declarations
            .iter()
            .map(|(id, _, _, path)| EvidenceRecord {
                owner_type: "site".to_owned(),
                owner_id: (*id).to_owned(),
                ordinal: 0,
                kind: "source".to_owned(),
                extractor: "fixture".to_owned(),
                extractor_version: "1".to_owned(),
                path: (*path).to_owned(),
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 1,
                detail: None,
                properties: json!({}),
            })
            .collect();
        let projected = project_snapshot(&snapshot, 500);
        for id in ["manifest", "without-declarations"] {
            assert!(
                projected.nodes.iter().any(|node| node.id == id),
                "the drift check needs the content hash of {id}"
            );
        }
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let manifest = |path: &str, declared: &[&str]| ManifestIdentity {
            path: path.to_owned(),
            digest: "fixed".to_owned(),
            declared: names(declared),
            drifted: false,
        };
        let manifests = [
            manifest("pyproject.toml", &["used-lib", "idle", "checker", "added"]),
            manifest("requirements-dev.txt", &["runner"]),
        ];
        for snapshot in [&snapshot, &projected] {
            let paths: BTreeSet<_> = manifest_paths_cancellable(snapshot, 500, || false)
                .unwrap()
                .into_iter()
                .filter(|path| !path.starts_with("node_modules/"))
                .collect();
            assert_eq!(paths, names(&["pyproject.toml", "requirements-dev.txt"]));
            let findings = analyze_dependencies(snapshot, &manifests);
            assert!(
                findings
                    .iter()
                    .all(|finding| finding.location.as_ref().unwrap().path == "pyproject.toml")
            );
            let reasons: BTreeSet<_> = findings
                .iter()
                .map(|finding| finding.reason.as_str())
                .collect();
            assert_eq!(
                reasons,
                BTreeSet::from([
                    "declared dependency has no graph usage edges: idle",
                    "production dependency is only referenced from test code: checker",
                    "graph dependency site is absent from the request-fixed manifest: gone",
                    "manifest pyproject.toml declares added but the snapshot has no matching site",
                ])
            );
            // A distribution can provide a module of another name.
            for name in ["idle", "checker"] {
                let finding = findings
                    .iter()
                    .find(|finding| finding.reason.ends_with(&format!(": {name}")))
                    .unwrap();
                assert_eq!(finding.confidence, Confidence::Indeterminate);
                assert_eq!(finding.blockers.len(), 1);
                assert_eq!(finding.blockers[0].kind, BlockerKind::IncompleteCoverage);
                assert!(
                    finding.blockers[0]
                        .detail
                        .contains(&format!("that {name} provides"))
                );
            }
        }
    }

    /// `(kind, dependency, manifest)` of every finding.
    fn reported(findings: &[HealthFinding]) -> BTreeSet<(FindingKind, String, String)> {
        findings
            .iter()
            .map(|finding| {
                let (_, name) = finding.reason.rsplit_once(": ").unwrap();
                let path = finding.location.as_ref().unwrap().path.clone();
                (finding.kind, name.to_owned(), path)
            })
            .collect()
    }

    fn web_import(
        id: &str,
        kind: &str,
        source: &str,
        specifier: &str,
        target: &str,
    ) -> (SiteRecord, EdgeRecord) {
        let site = ecosystem_site(id, source, kind, "web", specifier, target, json!({}));
        let edge = ecosystem_usage_edge_with_site(id, id, source, target, "web");
        (site, edge)
    }

    fn file_of_package(path: &str, language: &str, package: &str) -> NodeRecord {
        let mut file = ecosystem_file(path, path, language);
        file.properties["package_id"] = json!(package);
        file
    }

    #[test]
    fn a_web_import_uses_the_workspace_package_that_it_names_and_leads_to() {
        let mut unknown = ecosystem_file("unknown", "", "web");
        unknown.kind = "unknown_target".to_owned();
        unknown.properties = json!({"language": "web"});
        let mut symbol = ecosystem_file("symbol", "", "typescript");
        symbol.kind = "symbol".to_owned();
        symbol.properties = json!({"language": "typescript"});
        let mut published = ecosystem_package("package:utils", "utils", "", "web");
        published.properties = json!({"name": "utils", "language": "web"});
        let mut nodes = vec![
            unknown,
            symbol,
            published,
            ecosystem_package("app", "app", "app/package.json", "web"),
            file_of_package("app/main.ts", "typescript", "app"),
            file_of_package("app/main.test.ts", "typescript", "app"),
            file_of_package("app/page.astro", "astro", "app"),
            // Below a manifest that only configures its directory.
            file_of_package("app/utils/format.ts", "typescript", "app/utils"),
            file_of_package("nested/src/index.ts", "typescript", "nested/src"),
            file_of_package("idle/other.js", "javascript", "package:idle"),
            file_of_package("idle/cjs/check.js", "javascript", "idle/cjs"),
            // A package inside the directory of a package that it declares.
            ecosystem_package("inner", "inner", "outer/inner/package.json", "web"),
            file_of_package("outer/inner/main.ts", "typescript", "inner"),
            file_of_package("idle-kit/index.ts", "typescript", "idle-kit"),
            file_of_package("tool.py", "python", "scripts"),
        ];
        let workspace = ["@demo/kit", "unbuilt", "nested", "tested", "idle", "outer"];
        // Other names of a package that is declared under its own name too.
        let mut sites: Vec<_> = [
            ("kit", "package:@demo/kit"),
            ("old-kit", "package:@demo/kit"),
        ]
        .map(|(name, target)| {
            let id = format!("declares-{name}");
            ecosystem_site(
                &id,
                "app",
                "package_dependency",
                "web",
                name,
                target,
                json!({}),
            )
        })
        .into();
        for name in workspace {
            let id = format!("package:{name}");
            nodes.push(ecosystem_package(
                &id,
                name,
                &format!("{name}/package.json"),
                "web",
            ));
            nodes.push(file_of_package(
                &format!("{name}/index.ts"),
                "typescript",
                &id,
            ));
        }
        for name in workspace.into_iter().chain(["utils"]) {
            sites.push(ecosystem_site(
                &format!("declares-{name}"),
                "app",
                "package_dependency",
                "web",
                name,
                &format!("package:{name}"),
                json!({}),
            ));
        }
        let mut edges = Vec::new();
        sites.push(ecosystem_site(
            "inner-declares-outer",
            "inner",
            "package_dependency",
            "web",
            "outer",
            "package:outer",
            json!({}),
        ));
        for (kind, source, specifier, target) in [
            (
                "reexport",
                "app/page.astro",
                "@demo/kit/button",
                "@demo/kit/index.ts",
            ),
            // The entry point is build output that is not there.
            ("type_import", "app/main.ts", "unbuilt", "unknown"),
            ("import", "app/main.ts", "nested", "nested/src/index.ts"),
            (
                "dynamic_import",
                "app/main.test.ts",
                "tested",
                "tested/index.ts",
            ),
            ("import", "app/main.ts", "kit", "@demo/kit/index.ts"),
            // Path aliases that look like a package.
            (
                "import",
                "app/main.ts",
                "utils/format",
                "app/utils/format.ts",
            ),
            ("import", "app/main.ts", "idle", "app/utils/format.ts"),
            ("import", "app/main.ts", "idle", "idle-kit/index.ts"),
            ("import", "app/main.ts", "idle", "symbol"),
            // The package itself, built and not.
            ("import", "idle/other.js", "idle", "idle/index.ts"),
            ("import", "idle/other.js", "idle/missing", "unknown"),
            ("require", "idle/cjs/check.js", "idle", "idle/index.ts"),
            ("import", "outer/inner/main.ts", "outer", "outer/index.ts"),
            // Not imports of the Web worker.
            ("call", "app/main.ts", "idle", "idle/index.ts"),
            ("import", "tool.py", "idle", "unknown"),
        ] {
            let id = format!("{source}:{specifier}:{target}");
            let (site, edge) = web_import(&id, kind, source, specifier, target);
            sites.push(site);
            edges.push(edge);
        }
        // `require(idle)`
        let (mut computed, edge) =
            web_import("computed", "require", "app/main.ts", "idle", "unknown");
        computed.reason = Some("computed_specifier".to_owned());
        sites.push(computed);
        edges.push(edge);
        let snapshot = ecosystem_graph(ecosystem_profile("web", "web"), nodes, sites, edges);
        let finding = |kind, name: &str| (kind, name.to_owned(), "app/package.json".to_owned());
        for snapshot in [&snapshot, &project_snapshot(&snapshot, 1_000)] {
            assert_eq!(
                reported(&analyze_dependencies(snapshot, &[])),
                BTreeSet::from([
                    finding(FindingKind::TestOnlyDependency, "tested"),
                    finding(FindingKind::UnusedDependency, "idle"),
                    finding(FindingKind::UnusedDependency, "old-kit"),
                    finding(FindingKind::UnusedDependency, "utils"),
                ])
            );
        }
    }

    #[test]
    fn a_workspace_package_that_many_packages_declare_and_use_takes_linear_work() {
        const PACKAGES: usize = 50;
        const USAGES: usize = 200;
        let mut nodes = vec![
            ecosystem_package("shared", "shared", "shared/package.json", "web"),
            ecosystem_file("shared-index", "shared/index.ts", "typescript"),
        ];
        let mut sites = Vec::new();
        for index in 0..PACKAGES {
            let id = format!("app-{index}");
            nodes.push(ecosystem_package(
                &id,
                &id,
                &format!("{index}/package.json"),
                "web",
            ));
            sites.push(ecosystem_site(
                &format!("declaration-{index}"),
                &id,
                "package_dependency",
                "web",
                "shared",
                "shared",
                json!({}),
            ));
        }
        let mut edges = Vec::new();
        for index in 0..USAGES {
            let id = format!("file-{index}");
            let mut file = ecosystem_file(&id, &format!("0/{index}.ts"), "typescript");
            file.properties["package_id"] = json!("app-0");
            nodes.push(file);
            let (site, edge) = web_import(
                &format!("use-{index}"),
                "import",
                &id,
                "shared",
                "shared-index",
            );
            sites.push(site);
            edges.push(edge);
        }
        let snapshot = ecosystem_graph(ecosystem_profile("web", "web"), nodes, sites, edges);
        let maximum_work = 10 * (PACKAGES + USAGES);
        assert!(maximum_work < PACKAGES * USAGES);
        assert_eq!(
            analyze_dependencies_cancellable(&snapshot, &[], 100, maximum_work, || false),
            Ok(Vec::new())
        );
    }
}
