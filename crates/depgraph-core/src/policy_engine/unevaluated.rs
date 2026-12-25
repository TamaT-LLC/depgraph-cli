//! Boundary rules that a missing workspace file leaves incomplete.
//!
//! A worker can know which workspace packages a reference leads to and still
//! have no edge to a file of them: the file does not exist, for example before a
//! build, or another condition of the same import failed. A boundary rule then
//! reports nothing for the reference. The worker names the packages in the
//! evidence of the site, and this module lists the reference for each rule that
//! selects files of one of them.

use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use anyhow::Result;
use depgraph_store::{EvidenceRecord, GraphSnapshot, NodeRecord, SiteRecord};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    AdmittedEdge, PolicyEvaluationWork, SnapshotPolicyIndex, active_edge_bounded, evidence_kind,
    is_policy_evaluation_cancelled, is_policy_evaluation_resource_exhausted, node_package,
    policy_entity, policy_evidence_span, profile_matches_bounded, selector_matches_node_bounded,
    string_property,
};
use crate::policy::{
    MAX_UNEVALUATED_POLICY_REFERENCES, PolicyRule, PolicyRuleKind, PolicySelector,
    PolicySelectorKind, PolicyUnevaluatedReference, unevaluated_reference_order_key,
};

/// Site evidence property written by `withUnlocatedTargets` in the Web worker.
pub(super) const UNLOCATED_TARGETS_PROPERTY: &str = "unlocated_targets";

/// Package node property written by `packageProperties` in the Web worker for a
/// manifest without a name.
const UNNAMED_MANIFEST_PROPERTY: &str = "unnamed_manifest";

/// Total for the specifiers, reasons, locators, and paths of the entries: many
/// rules can select one reference, and each entry repeats its paths. The entry
/// limit alone bounds the IDs. This leaves most of
/// `DEFAULT_SERVICE_MAX_OUTPUT_BYTES` to the violations and the JSON around the
/// text, because `policy` drops the whole list when its output is too large.
pub(super) const MAX_UNEVALUATED_REFERENCES_TEXT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct UnlocatedTargets<'a> {
    #[serde(borrow)]
    packages: Vec<UnlocatedPackage<'a>>,
    /// Found for a branch of a failed `#` import. The worker leaves the owner to
    /// core.
    #[serde(borrow)]
    files: Vec<&'a str>,
    /// The worker followed every branch of the search and left nothing out.
    complete: bool,
}

#[derive(Deserialize)]
struct UnlocatedPackage<'a> {
    package_id: &'a str,
    /// Tried by the lookup, or found without an edge.
    #[serde(borrow)]
    paths: Vec<&'a str>,
}

/// Which package owns a path, by the directories of the current snapshot. The
/// worker cannot record the owner: a batch replayed from a checkpoint would keep
/// the ID of a package that has a new version since.
struct WorkspaceLayout<'a> {
    packages: BTreeMap<&'a str, &'a NodeRecord>,
    files: HashMap<&'a str, &'a NodeRecord>,
}

impl<'a> WorkspaceLayout<'a> {
    fn new_bounded(
        index: &SnapshotPolicyIndex<'a>,
        work: &mut PolicyEvaluationWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Self> {
        let mut property_of_nodes = |kind: &str, property: &str| {
            let nodes = index.nodes_by_kind.get(kind).into_iter().flatten().copied();
            let mut values = Vec::new();
            for node in nodes {
                work.step(is_cancelled)?;
                values.extend(
                    string_property(&node.properties, &[property]).map(|value| (value, node)),
                );
            }
            Ok::<_, anyhow::Error>(values)
        };
        Ok(Self {
            packages: property_of_nodes("package_instance", "workspace_path")?
                .into_iter()
                .collect(),
            files: property_of_nodes("file", "path")?.into_iter().collect(),
        })
    }

    /// The package of the nearest directory above a file or a package directory.
    fn package_around(&self, path: &str) -> Option<&'a NodeRecord> {
        let mut directory = path;
        while directory != "." {
            directory = directory.rsplit_once('/').map_or(".", |(parent, _)| parent);
            if let Some(package) = self.packages.get(directory) {
                return Some(package);
            }
        }
        None
    }

    /// Like the Web worker, gives a file outside every package to the first one.
    fn owner_of(&self, path: &str) -> Option<&'a NodeRecord> {
        let first = || self.packages.values().next().copied();
        self.package_around(path).or_else(first)
    }

    /// The package itself and, while its manifest has no name, the one around it.
    fn packages_of_files_in(&self, package: &'a NodeRecord) -> Vec<&'a NodeRecord> {
        std::iter::successors(Some(package), |package| {
            let unnamed = package.properties.get(UNNAMED_MANIFEST_PROPERTY);
            unnamed.filter(|unnamed| **unnamed == Value::Bool(true))?;
            self.package_around(string_property(&package.properties, &["workspace_path"])?)
        })
        .collect()
    }
}

struct UnlocatedReference<'a> {
    site: &'a SiteRecord,
    source: &'a NodeRecord,
    evidence: &'a EvidenceRecord,
    packages: Vec<(&'a NodeRecord, Vec<&'a str>)>,
    /// Files whose owners are still to be added to the packages.
    files: Vec<&'a str>,
    /// Neither the worker nor the edges left anything out. Otherwise a rule that
    /// selects the source may lack an entry or a path.
    complete: bool,
    /// Rule conditions can test the phase and environment, which only edges have.
    edges: Vec<AdmittedEdge<'a>>,
}

impl<'a> UnlocatedReference<'a> {
    /// `None` when the snapshot lacks a node or the property is malformed.
    fn new(
        site: &'a SiteRecord,
        evidence: &'a EvidenceRecord,
        property: &'a Value,
        index: &SnapshotPolicyIndex<'a>,
    ) -> Option<Self> {
        let node = |id: &str| index.nodes.get(id).copied();
        let targets = UnlocatedTargets::<'a>::deserialize(property).ok()?;
        Some(Self {
            site,
            source: node(&site.source)?,
            evidence,
            files: targets.files,
            complete: targets.complete,
            packages: targets
                .packages
                .into_iter()
                .map(|package| Some((node(package.package_id)?, package.paths)))
                .collect::<Option<_>>()?,
            edges: Vec::new(),
        })
    }

    fn add_owners_of_files(&mut self, layout: &WorkspaceLayout<'a>) {
        for path in std::mem::take(&mut self.files) {
            let Some(owner) = layout.owner_of(path) else {
                self.complete = false;
                continue;
            };
            let mut packages = self.packages.iter_mut();
            match packages.find(|(package, _)| package.id == owner.id) {
                Some((_, paths)) => paths.push(path),
                None => self.packages.push((owner, vec![path])),
            }
        }
    }
}

/// A reference and one of its packages that leave a rule incomplete.
struct UnevaluatedCandidate<'a> {
    rule: &'a PolicyRule,
    reference: &'a UnlocatedReference<'a>,
    package: &'a NodeRecord,
    paths: &'a [&'a str],
}

impl UnevaluatedCandidate<'_> {
    fn order_key(&self) -> impl Ord + '_ {
        unevaluated_reference_order_key(
            &self.rule.id,
            &self.reference.source.locator,
            &self.reference.site.id,
            &self.package.id,
        )
    }

    /// The paths that no scanned file has.
    fn missing_paths(&self, layout: &WorkspaceLayout<'_>) -> Vec<String> {
        let missing = self
            .paths
            .iter()
            .filter(|path| !layout.files.contains_key(**path));
        missing.map(|path| (*path).to_owned()).collect()
    }

    fn text_bytes(&self) -> usize {
        let UnlocatedReference {
            site,
            source,
            evidence,
            ..
        } = self.reference;
        let texts = [&site.specifier, &site.reason].into_iter().flatten();
        texts
            .chain([&source.locator, &self.package.locator, &evidence.path])
            .map(String::as_str)
            .chain(self.paths.iter().copied())
            .map(str::len)
            .sum()
    }

    fn to_unevaluated_reference(
        &self,
        layout: &WorkspaceLayout<'_>,
    ) -> Result<PolicyUnevaluatedReference> {
        let UnlocatedReference {
            site,
            source,
            evidence,
            ..
        } = self.reference;
        Ok(PolicyUnevaluatedReference {
            rule_id: self.rule.id.clone(),
            site_id: site.id.clone(),
            severity: self.rule.severity,
            source: policy_entity(source, self.rule.source.kind),
            specifier: site.specifier.clone().unwrap_or_default(),
            reason: site.reason.clone().unwrap_or_default(),
            target_package: policy_entity(self.package, PolicySelectorKind::Package),
            missing_paths: self.missing_paths(layout),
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
    if rules.is_empty() {
        return Ok((Vec::new(), false));
    }
    let mut work = PolicyEvaluationWork::new(maximum_work);
    let collected = unlocated_references_bounded(snapshot, index, &mut work, is_cancelled);
    let Some((mut references, mut incomplete)) = unless_exhausted(collected)? else {
        return Ok((Vec::new(), true));
    };
    if references.is_empty() {
        return Ok((Vec::new(), incomplete));
    }
    let layout = WorkspaceLayout::new_bounded(index, &mut work, is_cancelled);
    let Some(layout) = unless_exhausted(layout)? else {
        return Ok((Vec::new(), true));
    };
    for reference in &mut references {
        reference.add_owners_of_files(&layout);
    }
    // The canonical order starts with the rule, so once the list is full, no
    // later rule can add to it.
    rules.sort_unstable_by_key(|rule| &rule.rule.id);
    let mut candidates = Vec::new();
    for rule in &rules {
        let added = add_candidates_bounded(
            rule,
            index,
            &layout,
            &references,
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
        let Some(remaining) = remaining_bytes.checked_sub(candidate.text_bytes()) else {
            incomplete = true;
            break;
        };
        remaining_bytes = remaining;
        let reference = candidate.to_unevaluated_reference(&layout);
        match reference.and_then(|reference| reference.validate().map(|()| reference)) {
            Ok(reference) => unevaluated.push(reference),
            Err(_) => incomplete = true,
        }
    }
    Ok((unevaluated, incomplete))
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

/// Joins the evidence that names unlocated packages with its site and edges, and
/// tells whether some of it was unusable. An unusable edge marks its reference.
fn unlocated_references_bounded<'a>(
    snapshot: &'a GraphSnapshot,
    index: &SnapshotPolicyIndex<'a>,
    work: &mut PolicyEvaluationWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<(Vec<UnlocatedReference<'a>>, bool)> {
    let mut incomplete = false;
    let mut references = Vec::new();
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
        if let Some(reference) = UnlocatedReference::new(site, evidence, property, index) {
            let packages = reference.packages.iter();
            work.steps(
                packages
                    .map(|(_, paths)| 1 + paths.len())
                    .sum::<usize>()
                    .saturating_add(reference.files.len()),
                is_cancelled,
            )?;
            positions.insert(site.id.as_str(), references.len());
            references.push(reference);
        } else {
            incomplete = true;
        }
    }
    if references.is_empty() {
        return Ok((references, incomplete));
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
    Ok((references, incomplete))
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
    references: &'a [UnlocatedReference<'a>],
    candidates: &mut Vec<UnevaluatedCandidate<'a>>,
    work: &mut PolicyEvaluationWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<bool> {
    let mut incomplete = false;
    let mut packages_with_target_files = BTreeSet::new();
    for node in target_nodes {
        work.step(is_cancelled)?;
        if let Some(package_id) = string_property(&node.properties, &["package_id"])
            && packages_with_target_files.insert(package_id)
        {
            let package = index.nodes.get(package_id);
            let packages = package.map(|package| layout.packages_of_files_in(package));
            let packages = packages.into_iter().flatten();
            packages_with_target_files.extend(packages.map(|package| package.id.as_str()));
        }
    }
    let mut path_matcher = PathMatcher {
        target: &rule.target,
        layout,
        matches: HashMap::new(),
    };
    for reference in references {
        work.step(is_cancelled)?;
        let site = reference.site;
        if !source_ids.contains(site.source.as_str())
            || !profile_matches_bounded(&rule.profiles, &site.profile_id, work, is_cancelled)?
        {
            continue;
        }
        incomplete |= !reference.complete;
        let mut packages = Vec::new();
        for (package, paths) in &reference.packages {
            if packages_with_target_files.contains(package.id.as_str())
                || path_matcher.matches_any_bounded(paths, work, is_cancelled)?
            {
                packages.push((package, paths));
            }
        }
        // The condition is the most expensive check, so it comes last.
        if !packages.is_empty()
            && condition_matches_bounded(rule, &reference.edges, work, is_cancelled)?
        {
            candidates.extend(
                packages
                    .into_iter()
                    .map(|(package, paths)| UnevaluatedCandidate {
                        rule,
                        reference,
                        package,
                        paths,
                    }),
            );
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

/// A rule can select a path that has no node in the graph, such as unbuilt
/// output. Many references lead to the same path, so each is matched once.
struct PathMatcher<'a> {
    target: &'a PolicySelector,
    layout: &'a WorkspaceLayout<'a>,
    matches: HashMap<&'a str, bool>,
}

impl<'a> PathMatcher<'a> {
    fn matches_any_bounded(
        &mut self,
        paths: &'a [&'a str],
        work: &mut PolicyEvaluationWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<bool> {
        for &path in paths {
            work.step(is_cancelled)?;
            let matches = match self.matches.get(path) {
                Some(&matches) => matches,
                None => {
                    let file = match self.layout.files.get(path) {
                        Some(file) => Cow::Borrowed(*file),
                        None => Cow::Owned(missing_file(path, self.layout.owner_of(path))),
                    };
                    let matches =
                        selector_matches_node_bounded(&file, self.target, work, is_cancelled)?;
                    self.matches.insert(path, matches);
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

fn missing_file(path: &str, owner: Option<&NodeRecord>) -> NodeRecord {
    NodeRecord {
        id: String::new(),
        kind: "file".to_owned(),
        locator: format!("file://{path}"),
        display_name: path.to_owned(),
        properties: json!({ "path": path, "package_locator": owner.and_then(node_package) }),
    }
}
