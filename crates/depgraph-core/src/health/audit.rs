use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use depgraph_protocol::EvidenceKind;
use depgraph_store::{EdgeRecord, GraphSnapshot, NodeRecord};
use serde_json::json;

use crate::{
    policy::PolicyEvidenceSpan,
    query::{CycleLevel, cycles},
    service::{DepgraphServiceError, RepositoryRelativePath},
    service_graph::{CyclesRequest, cycles_bounded_with_cancellation},
};

use super::{
    BlockerKind, FindingBlocker, FindingIdentity, FindingKind, HealthFinding, Remediation,
    SourceLocation, SurfaceRole, classify_surface, finish_finding, unused::subject_location,
};
use super::{
    HealthAnalysisError,
    budget::{HealthAnalysisBudget, check_cancelled},
};

/// Minimum number of impacted nodes outside the changed subjects that makes a
/// reverse-impact result a wide-blast finding in the v1 audit contract.
pub const DEFAULT_WIDE_BLAST_RADIUS_MIN_ADDITIONAL_NODES: usize = 2;

/// Subject prefix of the findings that only say that a comparison with the base
/// was impossible.
const DEGRADED_SUBJECT_PREFIX: &str = "degraded:";

/// The IDs of the policy violations that the change adds, with their evidence.
pub type NewBoundaryViolations = BTreeMap<String, Vec<PolicyEvidenceSpan>>;

/// The finding reports no problem in the code. It says that the audit could not
/// look for one because there is no comparable base snapshot.
pub(crate) fn is_degraded_comparison(finding: &HealthFinding) -> bool {
    finding.subject_id.starts_with(DEGRADED_SUBJECT_PREFIX)
}

#[derive(Clone, Copy, Debug)]
pub struct AuditAnalysisOptions<'a> {
    /// The paths of the changed files. Findings point at these files first.
    pub changed_paths: &'a BTreeSet<&'a str>,
    /// For each changed node, a changed file that it belongs to.
    pub changed_node_paths: &'a BTreeMap<String, String>,
    pub new_boundary_violations: &'a NewBoundaryViolations,
    pub maximum_findings: usize,
    pub maximum_work: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditComparability {
    pub missing_base: bool,
    pub base_mismatch: bool,
    pub worktree_dirty: bool,
    pub profile_matrix_changed: bool,
    pub coverage_retreated: bool,
    pub policy_changed: bool,
    pub contract_changed: bool,
}

impl AuditComparability {
    #[must_use]
    pub fn blockers(&self) -> Vec<FindingBlocker> {
        let mut blockers = Vec::new();
        let mut push = |present: bool, kind: BlockerKind, detail: &str| {
            if present {
                blockers.push(FindingBlocker {
                    kind,
                    detail: detail.to_owned(),
                });
            }
        };
        push(
            self.missing_base,
            BlockerKind::MissingBaseSnapshot,
            "no completed snapshot matches the resolved base commit",
        );
        push(
            self.base_mismatch,
            BlockerKind::BaseSnapshotMismatch,
            "explicit base snapshot source_revision does not match the base OID",
        );
        push(
            self.worktree_dirty,
            BlockerKind::WorktreeDirty,
            "worktree has edits that are not in the changed-set HEAD",
        );
        push(
            self.profile_matrix_changed,
            BlockerKind::IncomparableProfileMatrix,
            "before/after profile matrix identities differ",
        );
        push(
            self.coverage_retreated,
            BlockerKind::IncomparableCoverage,
            "after snapshot completeness retreated relative to before",
        );
        push(
            self.policy_changed,
            BlockerKind::IncomparablePolicy,
            "policy digest differs between the audit inputs or the pinned live policy",
        );
        push(
            self.contract_changed,
            BlockerKind::IncomparableContract,
            "analyzer or finding contract versions differ from each other or the running contract",
        );
        blockers
    }

    #[must_use]
    pub fn new_checks_are_indeterminate(&self) -> bool {
        self.missing_base
            || self.base_mismatch
            || self.profile_matrix_changed
            || self.coverage_retreated
            || self.policy_changed
            || self.contract_changed
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthAuditInputIdentity {
    pub after_snapshot_id: String,
    pub before_snapshot_id: Option<String>,
    pub changed_oid: String,
}

#[must_use]
pub fn canonical_cycle_rotation(node_ids: &[String]) -> Vec<String> {
    let cycle = if node_ids.len() > 1 && node_ids.first() == node_ids.last() {
        &node_ids[..node_ids.len() - 1]
    } else {
        node_ids
    };
    if cycle.is_empty() {
        return Vec::new();
    }
    let mut best = cycle.to_vec();
    for start in 0..cycle.len() {
        let mut candidate = cycle[start..].to_vec();
        candidate.extend(cycle[..start].iter().cloned());
        if candidate < best {
            best = candidate;
        }
    }
    best
}

#[must_use]
pub fn analyze_changed_code(
    after: &GraphSnapshot,
    before: Option<&GraphSnapshot>,
    changed_node_ids: &[String],
    comparability: &AuditComparability,
) -> Vec<HealthFinding> {
    analyze_changed_code_cancellable(
        after,
        before,
        changed_node_ids,
        comparability,
        usize::MAX,
        usize::MAX,
        || false,
    )
    .expect("unbounded, non-cancellable changed-code analysis cannot fail")
}

pub fn analyze_changed_code_cancellable(
    after: &GraphSnapshot,
    before: Option<&GraphSnapshot>,
    changed_node_ids: &[String],
    comparability: &AuditComparability,
    maximum_findings: usize,
    maximum_work: usize,
    is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<HealthFinding>, HealthAnalysisError> {
    let new_boundary_violations = NewBoundaryViolations::new();
    analyze_changed_code_with_boundary_ids_cancellable(
        after,
        before,
        changed_node_ids,
        comparability,
        AuditAnalysisOptions {
            changed_paths: &BTreeSet::new(),
            changed_node_paths: &BTreeMap::new(),
            new_boundary_violations: &new_boundary_violations,
            maximum_findings,
            maximum_work,
        },
        is_cancelled,
    )
}

/// Analyze changed code with the policy evaluator's pinned boundary IDs.
///
/// Callers that have no policy evaluation (including the compatibility
/// wrapper above) pass an empty map.  In particular, graph diagnostics are not
/// interpreted here: policy violation IDs are the sole boundary identity.
pub fn analyze_changed_code_with_boundary_ids_cancellable(
    after: &GraphSnapshot,
    before: Option<&GraphSnapshot>,
    changed_node_ids: &[String],
    comparability: &AuditComparability,
    options: AuditAnalysisOptions<'_>,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Vec<HealthFinding>, HealthAnalysisError> {
    let mut budget = HealthAnalysisBudget::new(options.maximum_work);
    let shared_blockers = comparability.blockers();
    let new_checks_indeterminate = comparability.new_checks_are_indeterminate();
    let mut findings = Vec::new();
    let mut changed = BTreeSet::new();
    for node_id in changed_node_ids {
        budget.step(&mut is_cancelled)?;
        changed.insert(node_id.as_str());
    }
    if let Some(before) = before {
        let before_cycles =
            cycle_identities(before, options.maximum_work, &mut budget, &mut is_cancelled)?;
        let after_cycles =
            cycle_identities(after, options.maximum_work, &mut budget, &mut is_cancelled)?;
        let new_cycles = after_cycles.difference(&before_cycles).collect::<Vec<_>>();
        let cycle_locations =
            cycle_locations(after, &new_cycles, options.changed_paths, &mut is_cancelled)?;
        for (rotation, location) in new_cycles.into_iter().zip(cycle_locations) {
            budget.step(&mut is_cancelled)?;
            push_finding(
                &mut findings,
                options.maximum_findings,
                audit_finding(
                    FindingKind::NewCycle,
                    rotation.join("->"),
                    rotation.clone(),
                    location,
                    "cycle is present after the change and absent before",
                    &shared_blockers,
                    new_checks_indeterminate,
                ),
            )?;
        }
        for (identity, evidence) in options.new_boundary_violations {
            budget.step(&mut is_cancelled)?;
            push_finding(
                &mut findings,
                options.maximum_findings,
                audit_finding(
                    FindingKind::NewBoundaryViolation,
                    identity.clone(),
                    vec![identity.clone()],
                    boundary_location(evidence, options.changed_paths),
                    "boundary-violation semantic-path multiplicity increased; subject is a deterministic after-side policy-violation representative",
                    &shared_blockers,
                    new_checks_indeterminate,
                ),
            )?;
        }
        let api_changes = public_api_changes(before, after, &mut budget, &mut is_cancelled)?;
        let subjects = api_changes.iter().map(|(id, _)| id.as_str()).collect();
        let mut locations = public_subject_locations(
            [after, before],
            &subjects,
            options.changed_paths,
            &mut is_cancelled,
        )?;
        for change in api_changes {
            budget.step(&mut is_cancelled)?;
            push_finding(
                &mut findings,
                options.maximum_findings,
                audit_finding(
                    FindingKind::PublicApiChange,
                    change.0.clone(),
                    vec![change.0.clone()],
                    locations.remove(change.0.as_str()),
                    change.1,
                    &shared_blockers,
                    new_checks_indeterminate,
                ),
            )?;
        }
    } else {
        for kind in [
            FindingKind::NewCycle,
            FindingKind::NewBoundaryViolation,
            FindingKind::PublicApiChange,
        ] {
            budget.step(&mut is_cancelled)?;
            push_finding(
                &mut findings,
                options.maximum_findings,
                audit_finding(
                    kind,
                    format!("{DEGRADED_SUBJECT_PREFIX}{}", kind.as_str()),
                    vec![kind.as_str().to_owned()],
                    None,
                    "new-only comparison degraded because a comparable base snapshot is unavailable",
                    &shared_blockers,
                    true,
                ),
            )?;
        }
    }
    let mut impacted = reverse_impact(after, changed_node_ids, &mut budget, &mut is_cancelled)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    if let Some(before) = before.filter(|_| !comparability.base_mismatch) {
        for node_id in reverse_impact(before, changed_node_ids, &mut budget, &mut is_cancelled)? {
            budget.step(&mut is_cancelled)?;
            impacted.insert(node_id);
        }
    }
    let changed_count = changed.len();
    let mut additional_impacted = 0_usize;
    for node_id in &impacted {
        budget.step(&mut is_cancelled)?;
        additional_impacted += usize::from(!changed.contains(node_id.as_str()));
    }
    if changed_count > 0 && additional_impacted >= DEFAULT_WIDE_BLAST_RADIUS_MIN_ADDITIONAL_NODES {
        let impacted_count = impacted.len();
        let impacted = impacted.into_iter().collect::<Vec<_>>();
        let subject = changed
            .first()
            .map_or_else(|| "changed-set".to_owned(), |&id| id.to_owned());
        let location = changed_location(
            std::iter::once(after).chain(before),
            &changed,
            &options,
            &mut is_cancelled,
        )?;
        let blast_blockers = shared_blockers
            .iter()
            .filter(|blocker| {
                matches!(
                    blocker.kind,
                    BlockerKind::BaseSnapshotMismatch
                        | BlockerKind::WorktreeDirty
                        | BlockerKind::IncomparableProfileMatrix
                        | BlockerKind::IncomparableCoverage
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        push_finding(
            &mut findings,
            options.maximum_findings,
            audit_finding(
                FindingKind::WideBlastRadius,
                subject,
                impacted,
                location,
                format!(
                    "reverse impact reaches {} nodes from {changed_count} changed nodes",
                    impacted_count
                ),
                &blast_blockers,
                !blast_blockers.is_empty(),
            ),
        )?;
    }
    budget.step(&mut is_cancelled)?;
    findings.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(findings)
}

/// Where the nodes with the IDs `wanted` are, by ID. The first of `snapshots`
/// that has a node decides.
///
/// Like the other lookups of locations, this only filters loaded records. It is
/// not charged, so that an audit does not fail for the sake of its locations.
fn node_locations<'a>(
    snapshots: impl IntoIterator<Item = &'a GraphSnapshot>,
    wanted: &BTreeSet<&str>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, SourceLocation>, HealthAnalysisError> {
    let mut locations = BTreeMap::new();
    if wanted.is_empty() {
        return Ok(locations);
    }
    for snapshot in snapshots {
        for node in &snapshot.nodes {
            check_cancelled(is_cancelled)?;
            if wanted.contains(node.id.as_str())
                && !locations.contains_key(node.id.as_str())
                && let Some(location) = node_location(node)
            {
                locations.insert(node.id.as_str(), location);
            }
        }
    }
    Ok(locations)
}

/// The path of a package can name its directory, so only its manifest counts. The
/// path of the standard library of Rust is not in the repository.
fn node_location(node: &NodeRecord) -> Option<SourceLocation> {
    let property = |key: &str| node.properties.get(key)?.as_str();
    if node.properties.get("bundled_sysroot") == Some(&json!(true)) {
        return None;
    }
    if matches!(node.kind.as_str(), "package" | "package_instance") {
        return file_location(property("manifest_path")?);
    }
    // A Cargo target names its file in `src_path`.
    subject_location(node).or_else(|| {
        ["src_path", "relative_path"]
            .into_iter()
            .find_map(|key| file_location(property(key)?))
    })
}

pub(super) fn file_location(path: &str) -> Option<SourceLocation> {
    Some(SourceLocation {
        path: RepositoryRelativePath::parse(path)
            .ok()?
            .as_str()
            .to_owned(),
        start_line: None,
        start_column: None,
        end_line: None,
        end_column: None,
    })
}

/// The place that a record of evidence names, from its start and end as lines
/// and columns. Evidence of a run or a build can have no path in the repository.
fn evidence_location(
    path: &str,
    (start_line, start_column): (u64, u64),
    (end_line, end_column): (u64, u64),
) -> Option<SourceLocation> {
    Some(SourceLocation {
        start_line: Some(start_line),
        start_column: Some(start_column),
        end_line: Some(end_line),
        end_column: Some(end_column),
        ..file_location(path)?
    })
}

/// Where the evidence of a violation is. A build can name a file that it
/// generated, so observations come after what was read from the source.
fn boundary_location(
    evidence: &[PolicyEvidenceSpan],
    changed_paths: &BTreeSet<&str>,
) -> Option<SourceLocation> {
    evidence
        .iter()
        .filter_map(|span| {
            let is_observed = matches!(span.kind, EvidenceKind::Build | EvidenceKind::Runtime);
            let location = evidence_location(
                &span.path,
                (span.start_line.into(), span.start_column.into()),
                (span.end_line.into(), span.end_column.into()),
            )?;
            Some((
                (is_observed, !changed_paths.contains(span.path.as_str())),
                location,
            ))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, location)| location)
}

/// Where a changed node is. A node that only the base snapshot has can be in a
/// deleted file, so it comes last. A node can also count as changed because of
/// a file that only describes it, such as the manifest of its module. Then that
/// file is the location, not the file of the node.
fn changed_location<'a>(
    snapshots: impl IntoIterator<Item = &'a GraphSnapshot>,
    changed: &BTreeSet<&str>,
    options: &AuditAnalysisOptions<'_>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Option<SourceLocation>, HealthAnalysisError> {
    for snapshot in snapshots {
        let mut first = None;
        for node in &snapshot.nodes {
            check_cancelled(is_cancelled)?;
            let id = node.id.as_str();
            if !changed.contains(id) {
                continue;
            }
            let own = node_location(node)
                .filter(|location| options.changed_paths.contains(location.path.as_str()));
            let is_description = own.is_none();
            let location = own.or_else(|| file_location(options.changed_node_paths.get(id)?));
            let order = (is_description, id);
            if let Some(location) = location
                && first.as_ref().is_none_or(|(known, _)| order < *known)
            {
                first = Some((order, location));
            }
        }
        if let Some((_, location)) = first {
            return Ok(Some(location));
        }
    }
    Ok(None)
}

/// Where a dependency of each subject is written. `subjects_of` gives the
/// subjects that an edge belongs to, each with the order of the edge in it. What
/// a build or a run observed does not count, because it can name generated files.
fn evidence_locations<'a, Subject: Copy + Ord>(
    snapshot: &'a GraphSnapshot,
    changed_paths: &BTreeSet<&str>,
    is_cancelled: &mut impl FnMut() -> bool,
    subjects_of: impl Fn(&'a EdgeRecord) -> Vec<(Subject, usize)>,
) -> Result<BTreeMap<Subject, SourceLocation>, HealthAnalysisError> {
    let mut edges = HashMap::new();
    for edge in &snapshot.edges {
        check_cancelled(is_cancelled)?;
        let subjects = subjects_of(edge);
        if !subjects.is_empty() {
            edges.insert(edge.id.as_str(), subjects);
        }
    }
    let mut written = BTreeMap::new();
    for evidence in &snapshot.evidence {
        check_cancelled(is_cancelled)?;
        let is_observed = matches!(evidence.kind.as_str(), "build" | "runtime");
        let Some(subjects) = edges
            .get(evidence.owner_id.as_str())
            .filter(|_| evidence.owner_type == "edge" && !is_observed)
        else {
            continue;
        };
        let Some(location) = evidence_location(
            &evidence.path,
            (evidence.start_line, evidence.start_column),
            (evidence.end_line, evidence.end_column),
        ) else {
            continue;
        };
        for &(subject, place) in subjects {
            let order = (
                !changed_paths.contains(evidence.path.as_str()),
                place,
                evidence.path.as_str(),
                evidence.start_line,
                evidence.start_column,
            );
            let first = written
                .entry(subject)
                .or_insert_with(|| (order, location.clone()));
            if order < first.0 {
                *first = (order, location.clone());
            }
        }
    }
    Ok(written
        .into_iter()
        .map(|(subject, (_, location))| (subject, location))
        .collect())
}

/// Where the public subjects `wanted` are. A subject without a file of its own,
/// such as a symbol of another module, is where a dependency on it is written.
fn public_subject_locations<'a>(
    snapshots: [&'a GraphSnapshot; 2],
    wanted: &BTreeSet<&str>,
    changed_paths: &BTreeSet<&str>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, SourceLocation>, HealthAnalysisError> {
    let mut locations = node_locations(snapshots, wanted, is_cancelled)?;
    for snapshot in snapshots {
        if wanted.iter().all(|id| locations.contains_key(id)) {
            break;
        }
        let written = evidence_locations(snapshot, changed_paths, is_cancelled, |edge| {
            [edge.source.as_str(), edge.target.as_str()]
                .into_iter()
                .filter(|id| wanted.contains(id) && !locations.contains_key(id))
                .map(|id| (id, 0))
                .collect()
        })?;
        locations.extend(written);
    }
    Ok(locations)
}

/// Where a dependency of each cycle is written, in the order of `cycles`. The
/// dependencies written in `changed_paths` come first. A cycle whose
/// dependencies have no evidence is where one of its nodes is.
fn cycle_locations(
    snapshot: &GraphSnapshot,
    cycles: &[&Vec<String>],
    changed_paths: &BTreeSet<&str>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<Option<SourceLocation>>, HealthAnalysisError> {
    if cycles.is_empty() {
        return Ok(Vec::new());
    }
    let mut steps = HashMap::<_, Vec<_>>::new();
    for (cycle, node_ids) in cycles.iter().enumerate() {
        for (place, source) in node_ids.iter().enumerate() {
            check_cancelled(is_cancelled)?;
            let target = &node_ids[(place + 1) % node_ids.len()];
            steps
                .entry((source.as_str(), target.as_str()))
                .or_default()
                .push((cycle, place));
        }
    }
    let mut written = evidence_locations(snapshot, changed_paths, is_cancelled, |edge| {
        steps
            .get(&(edge.source.as_str(), edge.target.as_str()))
            .cloned()
            .unwrap_or_default()
    })?;
    let members = cycles
        .iter()
        .enumerate()
        .filter(|(cycle, _)| !written.contains_key(cycle))
        .flat_map(|(_, node_ids)| node_ids.iter().map(String::as_str))
        .collect();
    let nodes = node_locations([snapshot], &members, is_cancelled)?;
    let locations = cycles.iter().enumerate().map(|(cycle, node_ids)| {
        if let Some(location) = written.remove(&cycle) {
            return Some(location);
        }
        node_ids
            .iter()
            .filter_map(|id| nodes.get(id.as_str()))
            .min_by_key(|location| !changed_paths.contains(location.path.as_str()))
            .cloned()
    });
    Ok(locations.collect())
}

fn cycle_identities(
    snapshot: &GraphSnapshot,
    maximum_work: usize,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeSet<Vec<String>>, HealthAnalysisError> {
    let mut identities = BTreeSet::new();
    for level in [CycleLevel::Package, CycleLevel::File, CycleLevel::Symbol] {
        budget.step(is_cancelled)?;
        let detected = if maximum_work == usize::MAX {
            cycles(snapshot, level)
        } else {
            let maximum_traversal = maximum_work.min(crate::query::MAX_INTERACTIVE_QUERY_TRAVERSAL);
            let request = CyclesRequest::try_new(level, maximum_traversal)
                .map_err(|_| HealthAnalysisError::ResourceExhausted)?;
            let mut callback_error = None;
            let result = cycles_bounded_with_cancellation(snapshot, &request, &mut || {
                if callback_error.is_some() {
                    return true;
                }
                match budget.step(is_cancelled) {
                    Ok(()) => false,
                    Err(error) => {
                        callback_error = Some(error);
                        true
                    }
                }
            });
            if let Some(error) = callback_error {
                return Err(error);
            }
            result.map_err(map_cycle_error)?
        };
        for cycle in detected {
            budget.step(is_cancelled)?;
            identities.insert(canonical_cycle_rotation_bounded(
                &cycle.node_ids,
                budget,
                is_cancelled,
            )?);
        }
    }
    Ok(identities)
}

fn map_cycle_error(error: DepgraphServiceError) -> HealthAnalysisError {
    match error {
        DepgraphServiceError::Cancelled => HealthAnalysisError::Cancelled,
        DepgraphServiceError::ResourceExhausted
        | DepgraphServiceError::ResourceLimitExceeded { .. } => {
            HealthAnalysisError::ResourceExhausted
        }
        _ => HealthAnalysisError::Integrity,
    }
}

fn canonical_cycle_rotation_bounded(
    node_ids: &[String],
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<String>, HealthAnalysisError> {
    let cycle = if node_ids.len() > 1 && node_ids.first() == node_ids.last() {
        &node_ids[..node_ids.len() - 1]
    } else {
        node_ids
    };
    if cycle.is_empty() {
        return Ok(Vec::new());
    }
    let len = cycle.len();
    let mut best_start = 0_usize;
    for start in 1..len {
        budget.step(is_cancelled)?;
        for offset in 0..len {
            budget.step(is_cancelled)?;
            match cycle[(start + offset) % len].cmp(&cycle[(best_start + offset) % len]) {
                std::cmp::Ordering::Less => {
                    best_start = start;
                    break;
                }
                std::cmp::Ordering::Greater => break,
                std::cmp::Ordering::Equal => {}
            }
        }
    }
    let mut best = Vec::with_capacity(len);
    for offset in 0..len {
        budget.step(is_cancelled)?;
        best.push(cycle[(best_start + offset) % len].clone());
    }
    Ok(best)
}

fn public_api_changes(
    before: &GraphSnapshot,
    after: &GraphSnapshot,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<(String, String)>, HealthAnalysisError> {
    let before_public = public_subjects(before, budget, is_cancelled)?;
    let after_public = public_subjects(after, budget, is_cancelled)?;
    let mut changes = Vec::new();
    for (id, after_sig) in &after_public {
        budget.step(is_cancelled)?;
        match before_public.get(id) {
            None => changes.push((id.clone(), "public surface was added".to_owned())),
            Some(before_sig) if before_sig != after_sig => {
                changes.push((id.clone(), "public surface signature changed".to_owned()));
            }
            Some(_) => {}
        }
    }
    for id in before_public.keys() {
        budget.step(is_cancelled)?;
        if !after_public.contains_key(id) {
            changes.push((id.clone(), "public surface was removed".to_owned()));
        }
    }
    budget.step(is_cancelled)?;
    changes.sort();
    Ok(changes)
}

fn public_subjects(
    snapshot: &GraphSnapshot,
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<String, String>, HealthAnalysisError> {
    let mut subjects = BTreeMap::new();
    for node in &snapshot.nodes {
        budget.step(is_cancelled)?;
        if matches!(
            classify_surface(node).role,
            SurfaceRole::PublicSurface | SurfaceRole::EntryPoint
        ) {
            subjects.insert(
                node.id.clone(),
                depgraph_protocol::canonical_json(&json!({
                    "canonical_identity": node.properties.get("canonical_identity"),
                    "display_name": &node.display_name,
                    "exported": node.properties.get("exported"),
                    "kind": &node.kind,
                    "locator": &node.locator,
                    "public": node.properties.get("public"),
                    "signature": node.properties.get("signature"),
                    "symbol_kind": node.properties.get("symbol_kind"),
                    "type_kind": node.properties.get("type_kind"),
                    "visibility": node.properties.get("visibility"),
                })),
            );
        }
    }
    Ok(subjects)
}

fn reverse_impact(
    snapshot: &GraphSnapshot,
    changed: &[String],
    budget: &mut HealthAnalysisBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<String>, HealthAnalysisError> {
    let mut incoming = BTreeMap::<&str, Vec<&str>>::new();
    for edge in &snapshot.edges {
        budget.step(is_cancelled)?;
        incoming
            .entry(edge.target.as_str())
            .or_default()
            .push(edge.source.as_str());
    }
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    for id in changed {
        budget.step(is_cancelled)?;
        if seen.insert(id.clone()) {
            queue.push_back(id.clone());
        }
    }
    while let Some(current) = queue.pop_front() {
        budget.step(is_cancelled)?;
        if let Some(parents) = incoming.get(current.as_str()) {
            for parent in parents {
                budget.step(is_cancelled)?;
                if seen.insert((*parent).to_owned()) {
                    queue.push_back((*parent).to_owned());
                }
            }
        }
    }
    Ok(seen.into_iter().collect())
}

fn push_finding(
    findings: &mut Vec<HealthFinding>,
    maximum_findings: usize,
    finding: HealthFinding,
) -> Result<(), HealthAnalysisError> {
    if findings.len() >= maximum_findings {
        return Err(HealthAnalysisError::FindingLimit);
    }
    findings.push(finding);
    Ok(())
}

fn audit_finding(
    kind: FindingKind,
    subject_id: String,
    witness: Vec<String>,
    location: Option<SourceLocation>,
    reason: impl Into<String>,
    shared_blockers: &[FindingBlocker],
    force_indeterminate: bool,
) -> HealthFinding {
    let mut blockers = shared_blockers.to_vec();
    if force_indeterminate
        && !blockers
            .iter()
            .any(|blocker| blocker.kind.blocks_confirmed())
    {
        blockers.push(FindingBlocker {
            kind: BlockerKind::IncompleteCoverage,
            detail: "audit comparison is not confirmed".to_owned(),
        });
    }
    finish_finding(
        FindingIdentity {
            kind,
            subject_id: subject_id.clone(),
            profile_scope: None,
            witness_key: json!({ "witness": witness }),
        },
        kind.as_str(),
        location,
        reason.into(),
        blockers,
        Vec::new(),
        vec![Remediation {
            kind: "use-health-audit".to_owned(),
            detail: "inspect the snapshot pair, changed OID, and blockers before merging"
                .to_owned(),
        }],
        Vec::new(),
        false,
        !force_indeterminate && shared_blockers.is_empty(),
    )
}

#[cfg(test)]
mod tests {
    use depgraph_store::{
        CoverageRecord, DiagnosticRecord, EdgeRecord, EvidenceRecord, NodeRecord,
        ProfileMatrixRecord, ScanRecord,
    };
    use serde_json::json;

    use super::*;
    use crate::health::Confidence;

    fn empty_snapshot() -> GraphSnapshot {
        GraphSnapshot {
            scan: ScanRecord {
                id: "scan:audit".to_owned(),
                root: "/tmp/fixture".to_owned(),
                status: "completed".to_owned(),
                strict: false,
                started_at: "2026-01-01T00:00:00Z".to_owned(),
                completed_at: Some("2026-01-01T00:00:01Z".to_owned()),
                project_code_executed: false,
                error: None,
                parent_snapshot_id: None,
                source_revision: Some("a".repeat(40)),
                health_policy_config_digest: None,
                health_analyzer_version: None,
                health_finding_contract_version: None,
            },
            profiles: Vec::new(),
            nodes: Vec::new(),
            sites: Vec::new(),
            edges: Vec::new(),
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        }
    }

    #[test]
    fn issue_423_canonical_cycle_rotation_is_stable() {
        assert_eq!(
            canonical_cycle_rotation(&["b".to_owned(), "c".to_owned(), "a".to_owned()]),
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]
        );
        assert_eq!(
            canonical_cycle_rotation(&["a".to_owned(), "b".to_owned(), "c".to_owned()]),
            canonical_cycle_rotation(&["c".to_owned(), "a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            canonical_cycle_rotation(&["a".to_owned(), "b".to_owned(), "a".to_owned()]),
            canonical_cycle_rotation(&["b".to_owned(), "a".to_owned(), "b".to_owned()])
        );
    }

    #[test]
    fn issue_423_changed_code_analysis_is_bounded_and_cancellable() {
        let snapshot = empty_snapshot();
        assert_eq!(
            analyze_changed_code_cancellable(
                &snapshot,
                None,
                &[],
                &AuditComparability::default(),
                usize::MAX,
                0,
                || false,
            ),
            Err(HealthAnalysisError::ResourceExhausted)
        );
        assert_eq!(
            analyze_changed_code_cancellable(
                &snapshot,
                None,
                &[],
                &AuditComparability::default(),
                usize::MAX,
                usize::MAX,
                || true,
            ),
            Err(HealthAnalysisError::Cancelled)
        );
        assert_eq!(
            analyze_changed_code_cancellable(
                &snapshot,
                None,
                &[],
                &AuditComparability::default(),
                0,
                usize::MAX,
                || false,
            ),
            Err(HealthAnalysisError::FindingLimit)
        );
    }

    #[test]
    fn issue_438_missing_base_keeps_degraded_placeholders_and_blast_analysis() {
        let mut after = empty_snapshot();
        after.nodes = vec![
            NodeRecord {
                id: "file:changed".to_owned(),
                kind: "file".to_owned(),
                locator: "repo://src/changed.rs".to_owned(),
                display_name: "changed.rs".to_owned(),
                properties: json!({"path": "src/changed.rs", "language": "rust"}),
            },
            NodeRecord {
                id: "file:caller-a".to_owned(),
                kind: "file".to_owned(),
                locator: "repo://src/caller-a.rs".to_owned(),
                display_name: "caller-a.rs".to_owned(),
                properties: json!({"path": "src/caller-a.rs", "language": "rust"}),
            },
            NodeRecord {
                id: "file:caller-b".to_owned(),
                kind: "file".to_owned(),
                locator: "repo://src/caller-b.rs".to_owned(),
                display_name: "caller-b.rs".to_owned(),
                properties: json!({"path": "src/caller-b.rs", "language": "rust"}),
            },
        ];
        for (edge_id, caller) in [
            ("edge:caller-a-changed", "file:caller-a"),
            ("edge:caller-b-changed", "file:caller-b"),
        ] {
            after.edges.push(EdgeRecord {
                id: edge_id.to_owned(),
                site_id: None,
                source: caller.to_owned(),
                target: "file:changed".to_owned(),
                kind: "imports".to_owned(),
                phase: "semantic".to_owned(),
                environment: "host".to_owned(),
                profile_id: "rust:lib".to_owned(),
                resolution_status: "resolved".to_owned(),
                precision: "exact".to_owned(),
                condition: json!({}),
                generated: false,
            });
        }
        let changed = vec!["file:changed".to_owned()];
        let findings = analyze_changed_code(
            &after,
            None,
            &changed,
            &AuditComparability {
                missing_base: true,
                ..AuditComparability::default()
            },
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.suppressions.is_empty())
        );
        let degraded = findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding.kind,
                    FindingKind::NewCycle
                        | FindingKind::NewBoundaryViolation
                        | FindingKind::PublicApiChange
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(degraded.len(), 3);
        assert!(degraded.iter().all(|finding| {
            finding.confidence == Confidence::Indeterminate
                && finding.subject_id == format!("degraded:{}", finding.kind.as_str())
                && finding
                    .blockers
                    .iter()
                    .any(|blocker| blocker.kind == BlockerKind::MissingBaseSnapshot)
        }));
        assert!(
            findings
                .iter()
                .any(|finding| finding.kind == FindingKind::WideBlastRadius)
        );
    }

    #[test]
    fn findings_are_located_in_the_changed_files() {
        let node = |id: &str, kind: &str, properties| NodeRecord {
            id: id.to_owned(),
            kind: kind.to_owned(),
            locator: id.to_owned(),
            display_name: id.to_owned(),
            properties,
        };
        let edge = |source: &str, target: &str| EdgeRecord {
            id: format!("{source}->{target}"),
            site_id: None,
            source: source.to_owned(),
            target: target.to_owned(),
            kind: "imports".to_owned(),
            phase: "source".to_owned(),
            environment: "host".to_owned(),
            profile_id: "web".to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({}),
            generated: false,
        };
        let evidence = |source: &str, target: &str, path: &str, line| EvidenceRecord {
            owner_type: "edge".to_owned(),
            owner_id: format!("{source}->{target}"),
            ordinal: 0,
            kind: "source".to_owned(),
            extractor: "fixture".to_owned(),
            extractor_version: "1".to_owned(),
            path: path.to_owned(),
            start_line: line,
            start_column: 1,
            end_line: line,
            end_column: 9,
            detail: None,
            properties: json!({}),
        };
        let mut before = empty_snapshot();
        before.nodes = vec![
            node(
                "file:a",
                "file",
                json!({"path": "src/a.js", "manifest_path": "go.mod"}),
            ),
            node("file:b", "file", json!({"path": "src/b.js"})),
            node("file:c", "file", json!({"path": "src/c.js"})),
            node(
                "package_instance:p",
                "package_instance",
                json!({"path": "pkg/p", "manifest_path": "pkg/p/package.json"}),
            ),
            node(
                "package_instance:q",
                "package_instance",
                json!({"path": "pkg/q"}),
            ),
        ];
        before.edges = vec![edge("file:b", "file:a"), edge("file:c", "file:b")];
        let mut after = before.clone();
        before.nodes.push(node(
            "symbol:removed",
            "symbol",
            json!({"exported": true, "source_path": "src/old.js"}),
        ));
        after.nodes.push(node(
            "symbol:added",
            "symbol",
            json!({
                "exported": true, "source_path": "src/a.js",
                "source_span": {"start_line": 4, "start_column": 2}
            }),
        ));
        after.nodes.push(node(
            "build_unit:added",
            "build_unit",
            json!({"target_kind": "bin", "src_path": "src/bin/tool.rs"}),
        ));
        after.nodes.push(node(
            "external:std",
            "crate",
            json!({
                "exported": true, "bundled_sysroot": true,
                "source_path": "rust-sysroot/library/std/src/lib.rs"
            }),
        ));
        after.edges.extend([
            edge("file:a", "external:std"),
            edge("file:a", "file:b"),
            edge("package_instance:p", "package_instance:q"),
            edge("package_instance:q", "package_instance:p"),
        ]);
        after.evidence = vec![
            evidence("file:a", "file:b", "src/a.js", 3),
            evidence("file:b", "file:a", "src/b.js", 1),
            evidence("file:a", "external:std", "src/a.js", 7),
        ];
        // A run has no place in the repository, and a build names its output.
        for (kind, path) in [("runtime", ""), ("build", "dist/a.js")] {
            let mut observed = evidence("file:a", "file:b", path, 1);
            observed.kind = kind.to_owned();
            after.evidence.push(observed);
        }
        let locate = |changed: &str, path: &str, after: &GraphSnapshot| {
            let findings = analyze_changed_code_with_boundary_ids_cancellable(
                after,
                Some(&before),
                &[changed.to_owned()],
                &AuditComparability::default(),
                AuditAnalysisOptions {
                    changed_paths: &BTreeSet::from([path]),
                    changed_node_paths: &BTreeMap::from([(changed.to_owned(), path.to_owned())]),
                    new_boundary_violations: &NewBoundaryViolations::new(),
                    maximum_findings: usize::MAX,
                    maximum_work: usize::MAX,
                },
                || false,
            )
            .expect("unbounded analysis succeeds");
            let mut located = findings
                .into_iter()
                .map(|finding| {
                    let location = finding.location.expect("every finding is located");
                    (finding.subject_id, location.path, location.start_line)
                })
                .collect::<Vec<_>>();
            located.sort();
            located
        };
        let expect = |rows: &[(&str, &str, Option<u64>)]| {
            rows.iter()
                .map(|&(subject, path, line)| (subject.to_owned(), path.to_owned(), line))
                .collect::<Vec<_>>()
        };
        let packages = "package_instance:p->package_instance:q";
        assert_eq!(
            locate("file:a", "src/a.js", &after),
            expect(&[
                ("build_unit:added", "src/bin/tool.rs", None),
                ("external:std", "src/a.js", Some(7)),
                ("file:a", "src/a.js", None),
                ("file:a->file:b", "src/a.js", Some(3)),
                (packages, "pkg/p/package.json", None),
                ("symbol:added", "src/a.js", Some(4)),
                ("symbol:removed", "src/old.js", None),
            ])
        );
        // The dependency of the changed file comes first, whatever its place is.
        let located = locate("file:b", "src/b.js", &after);
        for row in expect(&[
            ("file:b", "src/b.js", None),
            ("file:a->file:b", "src/b.js", Some(1)),
        ]) {
            assert!(located.contains(&row), "{row:?} in {located:?}");
        }
        // The file did not change. Its module did.
        let located = locate("file:a", "go.mod", &after);
        assert!(located.contains(&expect(&[("file:a", "go.mod", None)])[0]));
        after
            .evidence
            .retain(|evidence| evidence.kind != "source" || evidence.owner_id.ends_with("std"));
        let located = locate("file:b", "src/b.js", &after);
        assert!(located.contains(&expect(&[("file:a->file:b", "src/b.js", None)])[0]));
    }

    #[test]
    fn issue_438_boundary_identity_uses_policy_ids_not_diagnostic_text() {
        let mut before = empty_snapshot();
        before.diagnostics.push(DiagnosticRecord {
            ordinal: 1,
            id: "diagnostic:boundary-text".to_owned(),
            severity: "error".to_owned(),
            code: "architecture-boundary".to_owned(),
            message: "boundary text is not a policy result".to_owned(),
            path: None,
            adapter: None,
            start_line: None,
            start_column: None,
            end_line: None,
            end_column: None,
            properties: json!({}),
        });
        let mut after = before.clone();
        after.diagnostics[0].id = "diagnostic:boundary-text-after".to_owned();
        let changed = vec!["file:changed".to_owned()];
        let without_policy = analyze_changed_code(
            &after,
            Some(&before),
            &changed,
            &AuditComparability::default(),
        );
        assert!(
            !without_policy
                .iter()
                .any(|finding| finding.kind == FindingKind::NewBoundaryViolation)
        );

        let policy_id = "policy-violation:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let span = |kind, path: &str, line| PolicyEvidenceSpan {
            kind,
            path: path.to_owned(),
            start_line: line,
            start_column: 1,
            end_line: line,
            end_column: 2,
        };
        let evidence = vec![
            span(EvidenceKind::Build, "dist/changed.js", 1),
            span(EvidenceKind::Source, "src/a.ts", 2),
            span(EvidenceKind::Semantic, "src/changed.ts", 3),
        ];
        let violations = NewBoundaryViolations::from([(policy_id.to_owned(), evidence)]);
        let with_policy = analyze_changed_code_with_boundary_ids_cancellable(
            &after,
            Some(&before),
            &changed,
            &AuditComparability::default(),
            AuditAnalysisOptions {
                changed_paths: &BTreeSet::from(["dist/changed.js", "src/changed.ts"]),
                changed_node_paths: &BTreeMap::new(),
                new_boundary_violations: &violations,
                maximum_findings: usize::MAX,
                maximum_work: usize::MAX,
            },
            || false,
        )
        .expect("unbounded analysis succeeds");
        let boundary = with_policy
            .iter()
            .find(|finding| finding.kind == FindingKind::NewBoundaryViolation)
            .expect("pinned policy violation becomes an audit finding");
        assert_eq!(boundary.subject_id, policy_id);
        assert_eq!(
            boundary.location,
            evidence_location("src/changed.ts", (3, 1), (3, 2))
        );
        assert!(boundary.id.starts_with("finding:sha256:"));
    }

    #[test]
    fn issue_446_audit_findings_never_promote_to_confirmed() {
        for kind in [
            FindingKind::NewCycle,
            FindingKind::NewBoundaryViolation,
            FindingKind::PublicApiChange,
            FindingKind::WideBlastRadius,
        ] {
            let finding = audit_finding(
                kind,
                format!("subject:{}", kind.as_str()),
                vec![kind.as_str().to_owned()],
                None,
                "clean comparable audit finding",
                &[],
                false,
            );
            assert_eq!(finding.confidence, Confidence::Probable, "{kind:?}");
        }
    }

    #[test]
    fn issue_423_deleted_subject_uses_before_snapshot_for_blast_radius() {
        let mut before = empty_snapshot();
        before.nodes = vec![
            NodeRecord {
                id: "file:caller-a".to_owned(),
                kind: "file".to_owned(),
                locator: "repo://src/caller-a.rs".to_owned(),
                display_name: "caller-a.rs".to_owned(),
                properties: json!({"path": "src/caller-a.rs", "language": "rust"}),
            },
            NodeRecord {
                id: "file:caller-b".to_owned(),
                kind: "file".to_owned(),
                locator: "repo://src/caller-b.rs".to_owned(),
                display_name: "caller-b.rs".to_owned(),
                properties: json!({"path": "src/caller-b.rs", "language": "rust"}),
            },
            NodeRecord {
                id: "file:deleted".to_owned(),
                kind: "file".to_owned(),
                locator: "repo://src/deleted.rs".to_owned(),
                display_name: "deleted.rs".to_owned(),
                properties: json!({"path": "src/deleted.rs", "language": "rust"}),
            },
        ];
        for (edge_id, caller) in [
            ("edge:caller-a-deleted", "file:caller-a"),
            ("edge:caller-b-deleted", "file:caller-b"),
        ] {
            before.edges.push(EdgeRecord {
                id: edge_id.to_owned(),
                site_id: None,
                source: caller.to_owned(),
                target: "file:deleted".to_owned(),
                kind: "imports".to_owned(),
                phase: "semantic".to_owned(),
                environment: "host".to_owned(),
                profile_id: "rust:lib".to_owned(),
                resolution_status: "resolved".to_owned(),
                precision: "exact".to_owned(),
                condition: json!({}),
                generated: false,
            });
        }
        let after = empty_snapshot();
        let findings = analyze_changed_code(
            &after,
            Some(&before),
            &["file:deleted".to_owned()],
            &AuditComparability::default(),
        );
        let blast = findings
            .iter()
            .find(|finding| finding.kind == FindingKind::WideBlastRadius)
            .expect("blast radius from deleted subject");
        assert!(blast.reason.contains("3 nodes from 1 changed nodes"));

        let first = analyze_changed_code(
            &after,
            Some(&before),
            &["file:deleted".to_owned(), "file:z-absent".to_owned()],
            &AuditComparability::default(),
        );
        let reversed = analyze_changed_code(
            &after,
            Some(&before),
            &["file:z-absent".to_owned(), "file:deleted".to_owned()],
            &AuditComparability::default(),
        );
        let blast_id = |findings: &[HealthFinding]| {
            findings
                .iter()
                .find(|finding| finding.kind == FindingKind::WideBlastRadius)
                .expect("wide blast radius")
                .id
                .clone()
        };
        assert_eq!(blast_id(&first), blast_id(&reversed));
    }
}
