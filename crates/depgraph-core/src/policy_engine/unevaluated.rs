//! Boundary rules that a missing workspace file leaves incomplete.
//!
//! A worker can know which workspace packages a reference leads to and still
//! have no edge to a file of them: the file does not exist, for example before a
//! build, or another condition of the same import failed. A boundary rule then
//! reports nothing for the reference. The worker names the packages in the
//! evidence of the site, and this module lists the reference for each rule that
//! selects files of one of them.

use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashMap},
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

/// Package node property written by `addPackageNode` in the Web worker for a
/// nested manifest without a name. Its files also count for this package.
const ENCLOSING_PACKAGE_PROPERTY: &str = "enclosing_package_id";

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
    /// The worker followed every branch of the search and left nothing out.
    complete: bool,
}

#[derive(Deserialize)]
struct UnlocatedPackage<'a> {
    package_id: &'a str,
    #[serde(borrow)]
    missing_paths: Vec<&'a str>,
}

struct UnlocatedReference<'a> {
    site: &'a SiteRecord,
    source: &'a NodeRecord,
    evidence: &'a EvidenceRecord,
    packages: Vec<(&'a NodeRecord, Vec<&'a str>)>,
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
            complete: targets.complete,
            packages: targets
                .packages
                .into_iter()
                .map(|package| Some((node(package.package_id)?, package.missing_paths)))
                .collect::<Option<_>>()?,
            edges: Vec::new(),
        })
    }
}

/// A reference and one of its packages that leave a rule incomplete.
struct UnevaluatedCandidate<'a> {
    rule: &'a PolicyRule,
    reference: &'a UnlocatedReference<'a>,
    package: &'a NodeRecord,
    missing_paths: &'a [&'a str],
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
            .chain(self.missing_paths.iter().copied())
            .map(str::len)
            .sum()
    }

    fn to_unevaluated_reference(&self) -> Result<PolicyUnevaluatedReference> {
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
            missing_paths: self
                .missing_paths
                .iter()
                .map(|&path| path.to_owned())
                .collect(),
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
    let Some((references, mut incomplete)) = unless_exhausted(collected)? else {
        return Ok((Vec::new(), true));
    };
    if references.is_empty() {
        return Ok((Vec::new(), incomplete));
    }
    // The canonical order starts with the rule, so once the list is full, no
    // later rule can add to it.
    rules.sort_unstable_by_key(|rule| &rule.rule.id);
    let mut candidates = Vec::new();
    for rule in &rules {
        let added = add_candidates_bounded(
            rule,
            index,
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
        let reference = candidate.to_unevaluated_reference();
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
                packages.map(|(_, paths)| 1 + paths.len()).sum(),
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
            packages_with_target_files.extend(package.and_then(|package| {
                string_property(&package.properties, &[ENCLOSING_PACKAGE_PROPERTY])
            }));
        }
    }
    let mut missing_paths_matcher = MissingPathMatcher {
        target: &rule.target,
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
        for (package, missing_paths) in &reference.packages {
            if packages_with_target_files.contains(package.id.as_str())
                || missing_paths_matcher.matches_any_bounded(
                    package,
                    missing_paths,
                    work,
                    is_cancelled,
                )?
            {
                packages.push((package, missing_paths));
            }
        }
        // The condition is the most expensive check, so it comes last.
        if !packages.is_empty()
            && condition_matches_bounded(rule, &reference.edges, work, is_cancelled)?
        {
            candidates.extend(packages.into_iter().map(|(package, missing_paths)| {
                UnevaluatedCandidate {
                    rule,
                    reference,
                    package,
                    missing_paths,
                }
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

/// A rule can select only unbuilt output, which has no node in the graph. Many
/// references name the same missing path, so each path is matched once.
struct MissingPathMatcher<'a> {
    target: &'a PolicySelector,
    matches: HashMap<(&'a str, &'a str), bool>,
}

impl<'a> MissingPathMatcher<'a> {
    fn matches_any_bounded(
        &mut self,
        package: &'a NodeRecord,
        missing_paths: &'a [&'a str],
        work: &mut PolicyEvaluationWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<bool> {
        for &path in missing_paths {
            work.step(is_cancelled)?;
            let key = (package.id.as_str(), path);
            let matches = match self.matches.get(&key) {
                Some(&matches) => matches,
                None => {
                    let file = missing_file(package, path);
                    let matches =
                        selector_matches_node_bounded(&file, self.target, work, is_cancelled)?;
                    self.matches.insert(key, matches);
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

fn missing_file(package: &NodeRecord, path: &str) -> NodeRecord {
    NodeRecord {
        id: String::new(),
        kind: "file".to_owned(),
        locator: format!("file://{path}"),
        display_name: path.to_owned(),
        properties: json!({ "path": path, "package_locator": node_package(package) }),
    }
}
