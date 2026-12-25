//! Boundary rules that a missing workspace file leaves incomplete.
//!
//! A worker can know which workspace packages a reference leads to and still
//! have no edge to a file of them: the file does not exist, for example before a
//! build, or another condition of the same import failed. A boundary rule then
//! reports nothing for the reference. The worker records the packages that the
//! reference leads to, the paths that no file has, and the files that it found.
//! This module lists the reference for each rule that selects one of the paths or
//! files, or another file of a package that a missing file could belong to.

use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry},
};

use anyhow::Result;
use depgraph_store::{EvidenceRecord, GraphSnapshot, NodeRecord, SiteRecord};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    AdmittedEdge, MAX_SNAPSHOT_JSON_DEPTH, PolicyEvaluationWork, SnapshotPolicyIndex,
    active_edge_bounded, evidence_kind, is_policy_evaluation_cancelled,
    is_policy_evaluation_resource_exhausted, node_package, node_path, policy_entity,
    policy_evidence_span, profile_matches_bounded, selector_matches_node_bounded, string_property,
    validate_json_value_bounded_with_buf,
};
use crate::analysis_plan::{REPOSITORY_ROOT, parent_directory};
use crate::policy::{
    MAX_UNEVALUATED_POLICY_REFERENCES, PolicyRule, PolicyRuleKind, PolicySelector,
    PolicySelectorKind, PolicyUnevaluatedReference, unevaluated_reference_order_key,
};

/// Site evidence property written by `withUnlocatedTargets` in the Web worker.
pub(crate) const UNLOCATED_TARGETS_PROPERTY: &str = "unlocated_targets";

/// Property on the evidence of the edge from a package to its manifest, written by
/// the Web worker when the manifest only configures a directory of the package
/// around it.
const DIRECTORY_MANIFEST_PROPERTY: &str = "directory_manifest";

/// Total for the specifiers, reasons, locators, and paths of the entries: many
/// rules can select one reference, and each entry repeats its paths. The entry
/// limit alone bounds the IDs. This leaves most of
/// `DEFAULT_SERVICE_MAX_OUTPUT_BYTES` to the violations and the JSON around the
/// text, because `policy` drops the whole list when its output is too large.
pub(super) const MAX_UNEVALUATED_REFERENCES_TEXT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default, Deserialize, Eq, Hash, PartialEq)]
struct UnlocatedTargets<'a> {
    #[serde(borrow)]
    packages: Vec<UnlocatedPackage<'a>>,
    /// Found, but without an edge. The worker leaves the owner to core.
    #[serde(borrow)]
    files: Vec<&'a str>,
    /// The worker followed every branch of the search and left nothing out.
    complete: bool,
}

#[derive(Deserialize, Eq, Hash, PartialEq)]
struct UnlocatedPackage<'a> {
    package_id: &'a str,
    #[serde(borrow)]
    missing_paths: Vec<&'a str>,
}

type NodesByPath<'a> = BTreeMap<&'a str, Vec<&'a NodeRecord>>;

/// The files and packages of the current snapshot by their paths. A batch replayed
/// from a checkpoint can keep the nodes of an older version of a package, which
/// have other IDs and locators, next to the current ones. So a package is known by
/// its directory, and any node of a path can match.
struct WorkspaceLayout<'a> {
    packages: NodesByPath<'a>,
    files: NodesByPath<'a>,
    /// The directories of the manifests with `DIRECTORY_MANIFEST_PROPERTY`.
    configured_directories: BTreeSet<&'a str>,
}

impl<'a> WorkspaceLayout<'a> {
    fn new_bounded(
        snapshot: &'a GraphSnapshot,
        index: &SnapshotPolicyIndex<'a>,
        work: &mut PolicyEvaluationWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Self> {
        let mut nodes_by_path = |kind, path_of: fn(&'a NodeRecord) -> Option<&'a str>| {
            let mut nodes_by_path = NodesByPath::new();
            for &node in index.nodes_by_kind.get(kind).into_iter().flatten() {
                work.step(is_cancelled)?;
                if let Some(path) = path_of(node) {
                    nodes_by_path.entry(path).or_default().push(node);
                }
            }
            anyhow::Ok(nodes_by_path)
        };
        let packages = nodes_by_path("package_instance", package_directory)?;
        let files = nodes_by_path("file", node_path)?;
        let mut configured_directories = BTreeSet::new();
        for evidence in &snapshot.evidence {
            work.step(is_cancelled)?;
            let property = evidence.properties.get(DIRECTORY_MANIFEST_PROPERTY);
            if property.and_then(Value::as_bool) == Some(true) {
                configured_directories.insert(parent_directory(&evidence.path));
            }
        }
        Ok(Self {
            packages,
            files,
            configured_directories,
        })
    }

    /// The nearest directory of a package above a file or a package directory.
    fn package_directory_around(&self, path: &'a str) -> Option<&'a str> {
        let parents = std::iter::successors(Some(path), |path| {
            (*path != REPOSITORY_ROOT).then(|| parent_directory(path))
        });
        parents
            .skip(1)
            .find(|directory| self.packages.contains_key(directory))
    }

    /// Like the Web worker, gives a file outside every package to the first one.
    fn owner_directory_of(&self, path: &'a str) -> Option<&'a str> {
        let first = || self.packages.keys().next().copied();
        self.package_directory_around(path).or_else(first)
    }

    /// The nodes of the file, or what they would be if the file existed.
    fn file_nodes_at(&self, path: &'a str) -> Vec<Cow<'a, NodeRecord>> {
        if let Some(files) = self.files.get(path) {
            return files.iter().copied().map(Cow::Borrowed).collect();
        }
        let owner = self.owner_directory_of(path);
        let owners = owner.and_then(|directory| self.packages.get(directory));
        let owners = owners.into_iter().flatten();
        owners
            .map(|owner| Cow::Owned(missing_file_node(path, owner)))
            .collect()
    }

    /// The directories of the packages that the files of the package in `directory`
    /// count for: its own and, while its manifest only configures the directory,
    /// the one around it.
    fn package_directories_of_files_in(&self, directory: &'a str) -> impl Iterator<Item = &'a str> {
        std::iter::successors(Some(directory), |directory| {
            let only_configured = self.configured_directories.contains(directory);
            only_configured.then(|| self.package_directory_around(directory))?
        })
    }
}

fn package_directory(package: &NodeRecord) -> Option<&str> {
    string_property(&package.properties, &["workspace_path"])
}

/// A package that references lead to.
struct ReachedPackage<'a> {
    node: &'a NodeRecord,
    missing_paths: Vec<&'a str>,
    /// Directories of the packages that the file could belong to once it exists:
    /// `node` and the owners of `missing_paths`. Empty for a package that only a
    /// found file leads to.
    possible_owner_directories: BTreeSet<&'a str>,
    files_without_edge: Vec<&'a str>,
}

/// `None` when the snapshot lacks a node or the directory of a package.
fn reached_packages<'a>(
    targets: &UnlocatedTargets<'a>,
    index: &SnapshotPolicyIndex<'a>,
    layout: &WorkspaceLayout<'a>,
) -> Option<Vec<ReachedPackage<'a>>> {
    let mut reached = Vec::new();
    for package in &targets.packages {
        let node = index.nodes.get(package.package_id).copied()?;
        let owners = package.missing_paths.iter();
        let owners = owners.filter_map(|path| layout.owner_directory_of(path));
        let mut possible_owner_directories: BTreeSet<_> = owners
            .flat_map(|owner| layout.package_directories_of_files_in(owner))
            .collect();
        possible_owner_directories.insert(package_directory(node)?);
        reached.push(ReachedPackage {
            node,
            missing_paths: package.missing_paths.clone(),
            possible_owner_directories,
            files_without_edge: Vec::new(),
        });
    }
    for path in &targets.files {
        let owner = layout.owner_directory_of(path)?;
        let known = reached
            .iter()
            .position(|package| package_directory(package.node) == Some(owner));
        let position = known.unwrap_or_else(|| {
            reached.push(ReachedPackage {
                node: layout.packages[owner][0],
                missing_paths: Vec::new(),
                possible_owner_directories: BTreeSet::new(),
                files_without_edge: Vec::new(),
            });
            reached.len() - 1
        });
        reached[position].files_without_edge.push(path);
    }
    Some(reached)
}

struct UnlocatedReference<'a> {
    site: &'a SiteRecord,
    source: &'a NodeRecord,
    evidence: &'a EvidenceRecord,
    /// Position in `UnlocatedReferences::destinations`.
    destination: usize,
    /// Neither the worker nor the edges left anything out. Otherwise a rule that
    /// selects the source may lack an entry or a path.
    complete: bool,
    /// Rule conditions can test the phase and environment, which only edges have.
    edges: Vec<AdmittedEdge<'a>>,
}

struct UnlocatedReferences<'a> {
    references: Vec<UnlocatedReference<'a>>,
    /// Many references lead to the same packages and paths, which are often long
    /// lists, so each rule checks a list once.
    destinations: Vec<Vec<ReachedPackage<'a>>>,
}

/// A reference and one of its packages that leave a rule incomplete.
struct UnevaluatedCandidate<'a> {
    rule: &'a PolicyRule,
    reference: &'a UnlocatedReference<'a>,
    package: &'a ReachedPackage<'a>,
}

impl UnevaluatedCandidate<'_> {
    fn order_key(&self) -> impl Ord + '_ {
        unevaluated_reference_order_key(
            &self.rule.id,
            &self.reference.source.locator,
            &self.reference.site.id,
            &self.package.node.id,
        )
    }

    fn to_unevaluated_reference(&self) -> Result<PolicyUnevaluatedReference> {
        let UnlocatedReference {
            site,
            source,
            evidence,
            ..
        } = self.reference;
        let missing_paths = self.package.missing_paths.iter();
        Ok(PolicyUnevaluatedReference {
            rule_id: self.rule.id.clone(),
            site_id: site.id.clone(),
            severity: self.rule.severity,
            source: policy_entity(source, self.rule.source.kind),
            specifier: site.specifier.clone().unwrap_or_default(),
            reason: site.reason.clone().unwrap_or_default(),
            target_package: policy_entity(self.package.node, PolicySelectorKind::Package),
            missing_paths: missing_paths.map(|&path| path.to_owned()).collect(),
            profile_id: site.profile_id.clone(),
            evidence: vec![policy_evidence_span(evidence, evidence_kind(evidence)?)?],
        })
    }
}

/// A layer-boundary or forbidden-dependency rule whose target selects files,
/// with what its selectors resolved to.
pub(super) struct FileBoundaryRule<'a> {
    rule: &'a PolicyRule,
    source_ids: BTreeSet<&'a str>,
    target_nodes: Vec<&'a NodeRecord>,
}

impl<'a> FileBoundaryRule<'a> {
    /// `None` for any other rule.
    pub(super) fn new(
        rule: &'a PolicyRule,
        source_ids: BTreeSet<&'a str>,
        target_nodes: Vec<&'a NodeRecord>,
    ) -> Option<Self> {
        let forbids_files = matches!(
            rule.kind,
            PolicyRuleKind::LayerBoundary | PolicyRuleKind::ForbiddenDependency
        ) && rule.target.kind == PolicySelectorKind::File;
        forbids_files.then_some(Self {
            rule,
            source_ids,
            target_nodes,
        })
    }
}

/// Lists the references that leave a rule incomplete, in canonical order, and
/// tells whether entries or paths may be lacking. The list is informational: it
/// has a work budget of its own, and running out of it or finding data that
/// cannot be reported leaves entries out instead of failing the evaluation.
pub(super) fn list_unevaluated_references_bounded(
    snapshot: &GraphSnapshot,
    index: &SnapshotPolicyIndex<'_>,
    mut rules: Vec<FileBoundaryRule<'_>>,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<(Vec<PolicyUnevaluatedReference>, bool)> {
    let has_unlocated_targets = |evidence: &EvidenceRecord| {
        evidence
            .properties
            .get(UNLOCATED_TARGETS_PROPERTY)
            .is_some()
    };
    if rules.is_empty() || !snapshot.evidence.iter().any(has_unlocated_targets) {
        return Ok((Vec::new(), false));
    }
    let mut work = PolicyEvaluationWork::new(maximum_work);
    let layout = WorkspaceLayout::new_bounded(snapshot, index, &mut work, is_cancelled);
    let Some(layout) = unless_exhausted(layout)? else {
        return Ok((Vec::new(), true));
    };
    let collected = unlocated_references_bounded(snapshot, index, &layout, &mut work, is_cancelled);
    let Some(unlocated) = unless_exhausted(collected)? else {
        return Ok((Vec::new(), true));
    };
    // The canonical order starts with the rule, so once the list is full, no
    // later rule can add to it.
    rules.sort_unstable_by_key(|rule| &rule.rule.id);
    let mut incomplete = false;
    let mut candidates = Vec::new();
    for rule in &rules {
        let added = add_candidates_bounded(
            rule,
            index,
            &layout,
            &unlocated,
            &mut candidates,
            &mut work,
            is_cancelled,
        );
        let Some(rule_incomplete) = unless_exhausted(added)? else {
            incomplete = true;
            break;
        };
        incomplete |= rule_incomplete;
        if candidates.len() > MAX_UNEVALUATED_POLICY_REFERENCES {
            incomplete = true;
            break;
        }
    }
    candidates.sort_unstable_by(compare_candidates);
    candidates.dedup_by(|left, right| compare_candidates(left, right).is_eq());
    candidates.truncate(MAX_UNEVALUATED_POLICY_REFERENCES);
    let mut unevaluated = Vec::with_capacity(candidates.len());
    let mut remaining_bytes = MAX_UNEVALUATED_REFERENCES_TEXT_BYTES;
    for candidate in &candidates {
        let reference = candidate.to_unevaluated_reference();
        let reference = reference.and_then(|reference| {
            reference.validate()?;
            Ok(reference)
        });
        let Ok(reference) = reference else {
            incomplete = true;
            continue;
        };
        let Some(remaining) = remaining_bytes.checked_sub(text_bytes(&reference)) else {
            incomplete = true;
            break;
        };
        remaining_bytes = remaining;
        unevaluated.push(reference);
    }
    Ok((unevaluated, incomplete))
}

fn text_bytes(reference: &PolicyUnevaluatedReference) -> usize {
    let texts = [
        &reference.specifier,
        &reference.reason,
        &reference.source.locator,
        &reference.target_package.locator,
    ];
    let evidence_paths = reference.evidence.iter().map(|span| &span.path);
    texts
        .into_iter()
        .chain(&reference.missing_paths)
        .chain(evidence_paths)
        .map(String::len)
        .sum()
}

fn unless_exhausted<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Err(error) if is_policy_evaluation_resource_exhausted(&error) => Ok(None),
        result => result.map(Some),
    }
}

fn compare_candidates(
    left: &UnevaluatedCandidate<'_>,
    right: &UnevaluatedCandidate<'_>,
) -> Ordering {
    left.order_key().cmp(&right.order_key())
}

/// Charges the whole value before it is read. An unusable value gives targets that
/// are not complete.
fn unlocated_targets_bounded<'a>(
    property: &'a Value,
    work: &mut PolicyEvaluationWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<UnlocatedTargets<'a>> {
    let checked = validate_json_value_bounded_with_buf(
        property,
        UNLOCATED_TARGETS_PROPERTY,
        MAX_SNAPSHOT_JSON_DEPTH,
        &mut Vec::new(),
        work,
        is_cancelled,
    );
    match checked {
        Ok(()) => Ok(UnlocatedTargets::deserialize(property).unwrap_or_default()),
        Err(error)
            if is_policy_evaluation_cancelled(&error)
                || is_policy_evaluation_resource_exhausted(&error) =>
        {
            Err(error)
        }
        Err(_) => Ok(UnlocatedTargets::default()),
    }
}

/// Joins the unlocated targets in the evidence with their site and edges.
/// Unusable targets or edges mark their reference as incomplete.
fn unlocated_references_bounded<'a>(
    snapshot: &'a GraphSnapshot,
    index: &SnapshotPolicyIndex<'a>,
    layout: &WorkspaceLayout<'a>,
    work: &mut PolicyEvaluationWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<UnlocatedReferences<'a>> {
    let mut references = Vec::new();
    let mut destinations = Vec::new();
    let mut destination_of_targets = HashMap::new();
    let mut positions = HashMap::new();
    for site in &snapshot.sites {
        work.step(is_cancelled)?;
        let site_evidence = index.evidence_by_owner.get(&("site", site.id.as_str()));
        let Some((evidence, property)) = site_evidence.into_iter().flatten().find_map(|evidence| {
            let property = evidence.properties.get(UNLOCATED_TARGETS_PROPERTY)?;
            Some((*evidence, property))
        }) else {
            continue;
        };
        // No rule can select a source without a node.
        let Some(&source) = index.nodes.get(site.source.as_str()) else {
            continue;
        };
        let targets = unlocated_targets_bounded(property, work, is_cancelled)?;
        let search_complete = targets.complete;
        let destination = *destination_of_targets
            .entry(targets)
            .or_insert_with_key(|targets| {
                destinations.push(reached_packages(targets, index, layout));
                destinations.len() - 1
            });
        positions.insert(site.id.as_str(), references.len());
        references.push(UnlocatedReference {
            site,
            source,
            evidence,
            destination,
            complete: search_complete && destinations[destination].is_some(),
            edges: Vec::new(),
        });
    }
    for edge in &snapshot.edges {
        work.step(is_cancelled)?;
        let site_id = edge.site_id.as_deref();
        if let Some(&position) = site_id.and_then(|site_id| positions.get(site_id)) {
            match active_edge_bounded(edge, index, work, is_cancelled) {
                Ok(active) => references[position].edges.extend(active),
                // A condition beyond the size limits also reports exhaustion.
                Err(error) if is_policy_evaluation_cancelled(&error) || work.is_exhausted() => {
                    return Err(error);
                }
                Err(_) => references[position].complete = false,
            }
        }
    }
    Ok(UnlocatedReferences {
        references,
        destinations: destinations
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    })
}

/// Finds the references that leave a rule incomplete, and tells whether one that
/// the rule may apply to is itself incomplete. The precision, resolution status,
/// and evidence filters do not apply: they describe an edge to the missing file,
/// which does not exist.
fn add_candidates_bounded<'a>(
    FileBoundaryRule {
        rule,
        source_ids,
        target_nodes,
    }: &'a FileBoundaryRule<'a>,
    index: &SnapshotPolicyIndex<'a>,
    layout: &'a WorkspaceLayout<'a>,
    unlocated: &'a UnlocatedReferences<'a>,
    candidates: &mut Vec<UnevaluatedCandidate<'a>>,
    work: &mut PolicyEvaluationWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<bool> {
    let mut incomplete = false;
    let mut target = RuleTarget {
        selector: &rule.target,
        layout,
        package_directories: BTreeSet::new(),
        matched_paths: HashMap::new(),
    };
    for node in target_nodes {
        work.step(is_cancelled)?;
        let package_id = string_property(&node.properties, &["package_id"]);
        let package = package_id.and_then(|id| index.nodes.get(id).copied());
        if let Some(directory) = package.and_then(package_directory)
            && target.package_directories.insert(directory)
        {
            target
                .package_directories
                .extend(layout.package_directories_of_files_in(directory));
        }
    }
    let mut selected_packages = HashMap::new();
    for reference in &unlocated.references {
        work.step(is_cancelled)?;
        let site = reference.site;
        if !source_ids.contains(site.source.as_str())
            || !profile_matches_bounded(&rule.profiles, &site.profile_id, work, is_cancelled)?
        {
            continue;
        }
        incomplete |= !reference.complete;
        let packages = match selected_packages.entry(reference.destination) {
            Entry::Occupied(selected) => selected.into_mut(),
            Entry::Vacant(unknown) => {
                let packages = &unlocated.destinations[reference.destination];
                unknown.insert(target.selected_packages_bounded(packages, work, is_cancelled)?)
            }
        };
        // The condition is the most expensive check, so it comes last.
        if !packages.is_empty()
            && condition_matches_bounded(rule, &reference.edges, work, is_cancelled)?
        {
            candidates.extend(packages.iter().map(|&package| UnevaluatedCandidate {
                rule,
                reference,
                package,
            }));
        }
    }
    Ok(incomplete)
}

fn condition_matches_bounded(
    rule: &PolicyRule,
    edges: &[AdmittedEdge<'_>],
    work: &mut PolicyEvaluationWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<bool> {
    for edge in edges {
        if !edge
            .matched_rule_environments_bounded(&rule.condition, work, is_cancelled)?
            .is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the target of a rule selects. It can select a path that has no node in the
/// graph: unbuilt output, or a file that nothing has an edge to.
struct RuleTarget<'a> {
    selector: &'a PolicySelector,
    layout: &'a WorkspaceLayout<'a>,
    /// Directories of the packages that the selected files in the graph count for.
    package_directories: BTreeSet<&'a str>,
    /// Lists of paths can overlap, so each path is matched once.
    matched_paths: HashMap<&'a str, bool>,
}

impl<'a> RuleTarget<'a> {
    fn selected_packages_bounded(
        &mut self,
        packages: &'a [ReachedPackage<'a>],
        work: &mut PolicyEvaluationWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Vec<&'a ReachedPackage<'a>>> {
        let mut selected = Vec::new();
        for package in packages {
            work.step(is_cancelled)?;
            if !self
                .package_directories
                .is_disjoint(&package.possible_owner_directories)
                || self.matches_any_bounded(&package.missing_paths, work, is_cancelled)?
                || self.matches_any_bounded(&package.files_without_edge, work, is_cancelled)?
            {
                selected.push(package);
            }
        }
        Ok(selected)
    }

    fn matches_any_bounded(
        &mut self,
        paths: &'a [&'a str],
        work: &mut PolicyEvaluationWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<bool> {
        for &path in paths {
            work.step(is_cancelled)?;
            let matches = match self.matched_paths.get(path) {
                Some(&matches) => matches,
                None => {
                    let mut matches = false;
                    for file in self.layout.file_nodes_at(path) {
                        matches |= selector_matches_node_bounded(
                            &file,
                            self.selector,
                            work,
                            is_cancelled,
                        )?;
                    }
                    self.matched_paths.insert(path, matches);
                    matches
                }
            };
            if matches {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn missing_file_node(path: &str, owner: &NodeRecord) -> NodeRecord {
    NodeRecord {
        id: String::new(),
        kind: "file".to_owned(),
        locator: format!("file://{path}"),
        display_name: path.to_owned(),
        properties: json!({ "path": path, "package_locator": node_package(owner) }),
    }
}
