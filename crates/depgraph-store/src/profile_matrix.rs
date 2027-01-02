use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use depgraph_protocol::{Condition, stable_id_from_value};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    DiagnosticRecord, EdgeRecord, EvidenceRecord, GraphSnapshot, ProfileRecord, SiteRecord,
    read::evidence_order,
    snapshot::{CanonicalJsonSink, Sha256BufferedWriter},
};

pub const PROFILE_MATRIX_SCHEMA_VERSION: &str = "profile-matrix-v1";

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PhaseCoverageRecord {
    pub profile_ids: Vec<String>,
    pub sites: u64,
    pub edges: u64,
    pub evidence: u64,
    pub resolved: u64,
    pub candidates: u64,
    pub external: u64,
    pub unresolved: u64,
    pub completeness: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileAxisConflictRecord {
    pub profile_id: String,
    pub parent_profile_id: String,
    pub fields: Vec<String>,
    pub diagnostic_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileMatrixEntryRecord {
    pub id: String,
    pub effective_input_id: String,
    pub language: String,
    pub profile_ids: Vec<String>,
    pub parent_profile_ids: Vec<String>,
    pub phases: Vec<String>,
    pub condition_union: Value,
    pub phase_coverage: BTreeMap<String, PhaseCoverageRecord>,
    pub selection_reasons: Vec<String>,
    pub axis_conflicts: Vec<ProfileAxisConflictRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileCorrelationRecord {
    pub id: String,
    pub effective_profile_id: String,
    pub source: String,
    pub kind: String,
    pub specifier: String,
    pub status: String,
    pub condition_union: Value,
    pub conditions_by_phase: BTreeMap<String, Value>,
    pub targets_by_phase: BTreeMap<String, Vec<String>>,
    pub resolutions_by_phase: BTreeMap<String, Vec<String>>,
    pub site_ids_by_phase: BTreeMap<String, Vec<String>>,
    pub edge_ids_by_phase: BTreeMap<String, Vec<String>>,
    pub difference_reasons: Vec<String>,
    pub diagnostic_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileMatrixRecord {
    pub schema_version: String,
    pub entries: Vec<ProfileMatrixEntryRecord>,
    pub correlations: Vec<ProfileCorrelationRecord>,
    pub phase_coverage: BTreeMap<String, PhaseCoverageRecord>,
    pub difference_counts: BTreeMap<String, u64>,
}

impl Default for ProfileMatrixRecord {
    fn default() -> Self {
        Self {
            schema_version: PROFILE_MATRIX_SCHEMA_VERSION.to_owned(),
            entries: Vec::new(),
            correlations: Vec::new(),
            phase_coverage: BTreeMap::new(),
            difference_counts: BTreeMap::new(),
        }
    }
}

#[derive(Default)]
struct PhaseCoverageBuilder {
    profile_ids: BTreeSet<String>,
    completeness: BTreeSet<String>,
    tally: PhaseTally,
}

#[derive(Default)]
struct EntryBuilder<'a> {
    id: &'a str,
    language: &'a str,
    profile_ids: BTreeSet<&'a str>,
    parent_profile_ids: BTreeSet<&'a str>,
    phases: BTreeSet<&'static str>,
    phase_coverage: BTreeMap<&'static str, PhaseCoverageBuilder>,
    selection_reasons: BTreeSet<&'static str>,
    axis_conflicts: Vec<ProfileAxisConflictRecord>,
}

pub fn declared_parent_profile_id(profile: &ProfileRecord) -> Option<&str> {
    profile
        .properties
        .get("parent_profile_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

pub fn declared_effective_input_id(profile: &ProfileRecord) -> Option<&str> {
    profile
        .properties
        .get("effective_input_id")
        .and_then(Value::as_str)
        .filter(|value| valid_effective_input_id(value))
}

pub fn canonical_effective_input_id(profile: &ProfileRecord) -> String {
    if declared_parent_profile_id(profile).is_some()
        && let Some(effective_input_id) = declared_effective_input_id(profile)
    {
        return effective_input_id.to_owned();
    }
    stable_id_from_value(
        "effective-input",
        &json!({
            "schema_version": PROFILE_MATRIX_SCHEMA_VERSION,
            "root_profile_id": profile.id,
        }),
    )
}

fn valid_effective_input_id(value: &str) -> bool {
    value
        .strip_prefix("effective-input:sha256:")
        .is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

pub(crate) fn refresh_profile_matrix(snapshot: &mut GraphSnapshot, canonicalize_diagnostics: bool) {
    refresh_profile_matrix_inner(snapshot, canonicalize_diagnostics, true);
}

// Snapshot identity includes derived diagnostics/evidence, but not the matrix
// view itself. Without build/runtime site observations there can be no target
// conflicts, so only profile-axis diagnostics need to be reconstructed.
// Observed graphs keep the complete correlation path and its existing output.
pub(crate) fn refresh_profile_matrix_for_identity(snapshot: &mut GraphSnapshot) {
    let has_observed_sites = snapshot
        .evidence
        .iter()
        .any(|evidence| evidence.owner_type == "site" && is_observation(&evidence.kind));
    refresh_profile_matrix_inner(snapshot, false, has_observed_sites);
}

/// Whether evidence of this kind shows what a build or a run did.
pub(crate) fn is_observation(evidence_kind: &str) -> bool {
    matches!(evidence_kind, "build" | "runtime")
}

pub(crate) fn is_profile_matrix_diagnostic(diagnostic: &DiagnosticRecord) -> bool {
    diagnostic
        .properties
        .get("profile_matrix_schema")
        .and_then(Value::as_str)
        == Some(PROFILE_MATRIX_SCHEMA_VERSION)
}

fn refresh_profile_matrix_inner(
    snapshot: &mut GraphSnapshot,
    canonicalize_diagnostics: bool,
    include_graph: bool,
) {
    snapshot
        .diagnostics
        .retain(|diagnostic| !is_profile_matrix_diagnostic(diagnostic));
    let retained_diagnostic_ids = snapshot
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.id.as_str())
        .collect::<BTreeSet<_>>();
    snapshot.evidence.retain(|evidence| {
        evidence.owner_type != "diagnostic"
            || retained_diagnostic_ids.contains(evidence.owner_id.as_str())
    });
    let retained_diagnostic_count = snapshot.diagnostics.len();
    let next_diagnostic_ordinal = snapshot
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.ordinal)
        .max()
        .unwrap_or(-1)
        .saturating_add(1);

    snapshot.profile_matrix = ProfileMatrixRecord::default();
    let matrix = build_profile_matrix(snapshot, include_graph);
    let evidence_len_before_append = snapshot.evidence.len();
    append_matrix_diagnostics(snapshot, &matrix);
    let appended_evidence = snapshot.evidence.len() > evidence_len_before_append;
    snapshot.profile_matrix = matrix;
    if canonicalize_diagnostics {
        snapshot
            .diagnostics
            .sort_by(|left, right| left.id.cmp(&right.id));
        for (ordinal, diagnostic) in snapshot.diagnostics.iter_mut().enumerate() {
            diagnostic.ordinal = ordinal as i64;
        }
    } else {
        for (offset, diagnostic) in snapshot
            .diagnostics
            .iter_mut()
            .skip(retained_diagnostic_count)
            .enumerate()
        {
            diagnostic.ordinal = next_diagnostic_ordinal.saturating_add(offset as i64);
        }
    }
    if appended_evidence
        || !snapshot
            .evidence
            .is_sorted_by(|left, right| evidence_order(left, right).is_le())
    {
        snapshot.evidence.sort_by(evidence_order);
    }
}

/// Rebuilds the derived profile-matrix view after a caller has selected a
/// deterministic graph subset for presentation or export.
pub fn refresh_profile_matrix_view(snapshot: &mut GraphSnapshot) {
    refresh_profile_matrix(snapshot, true);
}

/// The phases a matrix distinguishes, in the order their names sort.
const PHASES: [&str; 4] = ["build", "runtime", "semantic", "static"];
const BUILD: usize = 0;
const RUNTIME: usize = 1;
const SEMANTIC: usize = 2;
const STATIC: usize = 3;

/// Index in [`PHASES`] of an edge phase or an evidence kind. Every other name
/// counts as static.
pub(crate) fn phase_index(name: &str) -> usize {
    match name {
        "build" => BUILD,
        "runtime" => RUNTIME,
        "semantic" => SEMANTIC,
        _ => STATIC,
    }
}

/// What one profile contributes to one phase.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PhaseTally {
    pub(crate) sites: u64,
    pub(crate) edges: u64,
    pub(crate) evidence: u64,
    pub(crate) resolved: u64,
    pub(crate) candidates: u64,
    pub(crate) external: u64,
    pub(crate) unresolved: u64,
}

impl PhaseTally {
    /// The name of a status that is counted separately, or an empty name.
    pub(crate) fn counted_status(resolution_status: &str) -> &'static str {
        ["resolved", "candidates", "external", "unresolved"]
            .into_iter()
            .find(|counted| *counted == resolution_status)
            .unwrap_or_default()
    }

    pub(crate) fn count_site(&mut self, resolution_status: &str) {
        self.sites += 1;
        match resolution_status {
            "resolved" => self.resolved += 1,
            "candidates" => self.candidates += 1,
            "external" => self.external += 1,
            "unresolved" => self.unresolved += 1,
            _ => {}
        }
    }

    fn add(&mut self, other: &Self) {
        self.sites += other.sites;
        self.edges += other.edges;
        self.evidence += other.evidence;
        self.resolved += other.resolved;
        self.candidates += other.candidates;
        self.external += other.external;
        self.unresolved += other.unresolved;
    }
}

/// Record counts per profile and phase.
#[derive(Default)]
pub(crate) struct ProfileTallies {
    profiles: Vec<(String, [PhaseTally; PHASES.len()])>,
    /// The place of each profile in `profiles`.
    places: HashMap<String, usize>,
    /// The profile counted last; neighboring records mostly share one.
    last: usize,
}

impl ProfileTallies {
    pub(crate) fn phase_mut(&mut self, profile_id: &str, phase: usize) -> &mut PhaseTally {
        let is_same = |(id, _): &(String, _)| id == profile_id;
        if !self.profiles.get(self.last).is_some_and(is_same) {
            self.last = self.places.get(profile_id).copied().unwrap_or_else(|| {
                let place = self.profiles.len();
                self.places.insert(profile_id.to_owned(), place);
                self.profiles
                    .push((profile_id.to_owned(), Default::default()));
                place
            });
        }
        &mut self.profiles[self.last].1[phase]
    }

    pub(crate) fn add(&mut self, other: &Self) {
        for (profile_id, phases) in &other.profiles {
            for (phase, tally) in phases.iter().enumerate() {
                self.phase_mut(profile_id, phase).add(tally);
            }
        }
    }
}

/// The effective input and the effective profile of each declared profile.
pub(crate) struct EffectiveProfile {
    input_id: String,
    pub(crate) id: String,
}

pub(crate) fn effective_profiles(profiles: &[ProfileRecord]) -> BTreeMap<&str, EffectiveProfile> {
    let declared = profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile))
        .collect::<BTreeMap<_, _>>();
    profiles
        .iter()
        .map(|profile| {
            let input_id = declared_parent_profile_id(profile)
                .and_then(|parent| declared.get(parent).copied())
                .map_or_else(
                    || canonical_effective_input_id(profile),
                    canonical_effective_input_id,
                );
            let id = effective_profile_id(&input_id);
            (profile.id.as_str(), EffectiveProfile { input_id, id })
        })
        .collect()
}

/// The matrix without its correlations: one entry per effective profile, and
/// the coverage of the whole graph per phase.
///
/// `condition_union` returns the union of the conditions under which the
/// effective profile with the given ID applies.
pub(crate) fn profile_matrix_without_correlations(
    profiles: &[ProfileRecord],
    effective: &BTreeMap<&str, EffectiveProfile>,
    tallies: &ProfileTallies,
    mut condition_union: impl FnMut(&str) -> Value,
) -> ProfileMatrixRecord {
    let declared = profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile))
        .collect::<BTreeMap<_, _>>();
    let mut entries = BTreeMap::<&str, EntryBuilder<'_>>::new();
    let mut graph_coverage = BTreeMap::<&'static str, PhaseCoverageBuilder>::new();
    for profile in profiles {
        let effective_profile = &effective[profile.id.as_str()];
        let entry = entries
            .entry(effective_profile.input_id.as_str())
            .or_insert_with(|| EntryBuilder {
                id: &effective_profile.id,
                language: canonical_language(&profile.language),
                ..EntryBuilder::default()
            });
        entry.profile_ids.insert(&profile.id);
        if let Some(parent) = declared_parent_profile_id(profile) {
            entry.parent_profile_ids.insert(parent);
            entry.selection_reasons.insert("parent-effective-input");
            entry.axis_conflicts.extend(
                declared
                    .get(parent)
                    .and_then(|parent_profile| profile_axis_conflict(profile, parent_profile)),
            );
        } else {
            entry.selection_reasons.insert("direct-effective-input");
        }
        for phase in profile_phases(profile) {
            entry.phases.insert(phase);
            for coverage in [&mut entry.phase_coverage, &mut graph_coverage] {
                let coverage = coverage.entry(phase).or_default();
                coverage.profile_ids.insert(profile.id.clone());
            }
        }
        for completeness in profile
            .coverage
            .iter()
            .flat_map(|coverage| &coverage.completeness)
        {
            if let Some(phase) = completeness_phase(completeness) {
                for coverage in [&mut entry.phase_coverage, &mut graph_coverage] {
                    let coverage = coverage.entry(phase).or_default();
                    coverage.completeness.insert(completeness.clone());
                }
            }
        }
    }

    for (profile_id, phases) in &tallies.profiles {
        let mut entry = effective
            .get(profile_id.as_str())
            .and_then(|effective| entries.get_mut(effective.input_id.as_str()));
        for (phase, tally) in PHASES.into_iter().zip(phases) {
            // Sites and edges of an undeclared profile are not covered.
            let tally = match &entry {
                Some(_) => *tally,
                None => PhaseTally {
                    evidence: tally.evidence,
                    ..PhaseTally::default()
                },
            };
            if tally == PhaseTally::default() {
                continue;
            }
            let entry_coverage = entry.as_deref_mut().map(|entry| {
                if tally.sites > 0 || tally.edges > 0 {
                    entry.phases.insert(phase);
                }
                &mut entry.phase_coverage
            });
            for coverage in entry_coverage.into_iter().chain([&mut graph_coverage]) {
                let coverage = coverage.entry(phase).or_default();
                coverage.profile_ids.insert(profile_id.clone());
                coverage.tally.add(&tally);
            }
        }
    }

    let mut entries = entries
        .into_iter()
        .map(|(input_id, entry)| {
            let mut axis_conflicts = entry.axis_conflicts;
            axis_conflicts.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
            ProfileMatrixEntryRecord {
                id: entry.id.to_owned(),
                effective_input_id: input_id.to_owned(),
                language: entry.language.to_owned(),
                profile_ids: owned_strings(entry.profile_ids),
                parent_profile_ids: owned_strings(entry.parent_profile_ids),
                phases: owned_strings(entry.phases),
                condition_union: condition_union(entry.id),
                phase_coverage: finish_phase_coverage(entry.phase_coverage),
                selection_reasons: owned_strings(entry.selection_reasons),
                axis_conflicts,
            }
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.id.cmp(&right.id));
    ProfileMatrixRecord {
        entries,
        phase_coverage: finish_phase_coverage(graph_coverage),
        ..ProfileMatrixRecord::default()
    }
}

fn owned_strings<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    values.into_iter().map(str::to_owned).collect()
}

fn finish_phase_coverage(
    coverage: BTreeMap<&'static str, PhaseCoverageBuilder>,
) -> BTreeMap<String, PhaseCoverageRecord> {
    coverage
        .into_iter()
        .map(|(phase, coverage)| {
            (
                phase.to_owned(),
                PhaseCoverageRecord {
                    profile_ids: coverage.profile_ids.into_iter().collect(),
                    sites: coverage.tally.sites,
                    edges: coverage.tally.edges,
                    evidence: coverage.tally.evidence,
                    resolved: coverage.tally.resolved,
                    candidates: coverage.tally.candidates,
                    external: coverage.tally.external,
                    unresolved: coverage.tally.unresolved,
                    completeness: coverage.completeness.into_iter().collect(),
                },
            )
        })
        .collect()
}

fn profile_axis_conflict(
    profile: &ProfileRecord,
    parent: &ProfileRecord,
) -> Option<ProfileAxisConflictRecord> {
    let fields = profile_axis_differences(profile, parent);
    if fields.is_empty() {
        return None;
    }
    let diagnostic_id = stable_id_from_value(
        "diagnostic",
        &json!({
            "code":"PROFILE_MATRIX_PROFILE_CONFLICT",
            "profile_id":profile.id,
            "parent_profile_id":parent.id,
            "fields":fields,
        }),
    );
    Some(ProfileAxisConflictRecord {
        profile_id: profile.id.clone(),
        parent_profile_id: parent.id.clone(),
        fields,
        diagnostic_id,
    })
}

/// Finds records by ID. Evidence is stored grouped by its owner in ID order,
/// so the owner is nearly always the record found last or the one after it.
struct RecordLookup<'a> {
    /// Record IDs in order, with the position of each record in its table.
    ids: Vec<(&'a str, usize)>,
    last: usize,
}

impl<'a> RecordLookup<'a> {
    fn new(ids: impl Iterator<Item = &'a str>) -> Self {
        let mut ids = ids.enumerate().map(|(at, id)| (id, at)).collect::<Vec<_>>();
        ids.sort_unstable();
        Self { ids, last: 0 }
    }

    fn find(&mut self, id: &str) -> Option<usize> {
        for at in self.last..self.ids.len().min(self.last + 2) {
            if self.ids[at].0 == id {
                self.last = at;
                return Some(self.ids[at].1);
            }
        }
        self.last = self
            .ids
            .binary_search_by(|(candidate, _)| (*candidate).cmp(id))
            .ok()?;
        Some(self.ids[self.last].1)
    }
}

fn build_profile_matrix(snapshot: &GraphSnapshot, include_graph: bool) -> ProfileMatrixRecord {
    let effective = effective_profiles(&snapshot.profiles);
    let mut tallies = ProfileTallies::default();
    if !include_graph {
        let mut cache = ConditionCache::default();
        return ProfileMatrixRecord {
            difference_counts: difference_counts(&[]),
            ..profile_matrix_without_correlations(&snapshot.profiles, &effective, &tallies, |_| {
                cache.union([])
            })
        };
    }

    let site_phases = tally_evidence(snapshot, &mut tallies);
    for (site, &phase) in snapshot.sites.iter().zip(&site_phases) {
        tallies
            .phase_mut(&site.profile_id, phase)
            .count_site(&site.resolution_status);
    }
    for edge in &snapshot.edges {
        tallies
            .phase_mut(&edge.profile_id, phase_index(&edge.phase))
            .edges += 1;
    }

    let correlations = correlate_sites(&effective, &snapshot.sites, &site_phases, &snapshot.edges);
    let mut conditions = HashMap::<&str, Vec<&Value>>::new();
    for correlation in &correlations {
        conditions
            .entry(&correlation.effective_profile_id)
            .or_default()
            .push(&correlation.condition_union);
    }
    // Without a correlated site, the conditions of the edges decide.
    let mut edge_conditions = HashMap::<&str, Vec<&Value>>::new();
    for edge in &snapshot.edges {
        if let Some(profile) = effective.get(edge.profile_id.as_str())
            && !conditions.contains_key(profile.id.as_str())
        {
            edge_conditions
                .entry(&profile.id)
                .or_default()
                .push(&edge.condition);
        }
    }
    conditions.extend(edge_conditions);
    let mut cache = ConditionCache::default();
    let matrix = profile_matrix_without_correlations(
        &snapshot.profiles,
        &effective,
        &tallies,
        |effective_profile_id| {
            let conditions = conditions.get(effective_profile_id);
            cache.union(conditions.into_iter().flatten().copied())
        },
    );
    ProfileMatrixRecord {
        difference_counts: difference_counts(&correlations),
        correlations,
        ..matrix
    }
}

/// The first evidence of a site, whose phase is that of the site.
#[derive(Clone, Copy)]
pub(crate) struct FirstEvidence {
    ordinal: i64,
    pub(crate) phase: usize,
}

impl FirstEvidence {
    pub(crate) const NONE: Self = Self {
        ordinal: i64::MAX,
        phase: STATIC,
    };

    /// Takes one more evidence of the site into account.
    pub(crate) fn observe(&mut self, ordinal: i64, phase: usize) {
        if ordinal < self.ordinal {
            *self = Self { ordinal, phase };
        }
    }

    /// Takes evidence of the same site that is stored later into account.
    pub(crate) fn merge(&mut self, later: Self) {
        self.observe(later.ordinal, later.phase);
    }
}

/// Counts the evidence of every site and edge, and returns the phase of each
/// site.
fn tally_evidence(snapshot: &GraphSnapshot, tallies: &mut ProfileTallies) -> Vec<usize> {
    let mut sites = RecordLookup::new(snapshot.sites.iter().map(|site| site.id.as_str()));
    let mut edges = RecordLookup::new(snapshot.edges.iter().map(|edge| edge.id.as_str()));
    let mut first_evidence = vec![FirstEvidence::NONE; snapshot.sites.len()];
    for evidence in &snapshot.evidence {
        let phase = phase_index(&evidence.kind);
        let profile_id = match evidence.owner_type.as_str() {
            "site" => sites.find(&evidence.owner_id).map(|site| {
                first_evidence[site].observe(evidence.ordinal, phase);
                &snapshot.sites[site].profile_id
            }),
            "edge" => edges
                .find(&evidence.owner_id)
                .map(|edge| &snapshot.edges[edge].profile_id),
            _ => None,
        };
        if let Some(profile_id) = profile_id {
            tallies.phase_mut(profile_id, phase).evidence += 1;
        }
    }
    first_evidence
        .into_iter()
        .map(|first| first.phase)
        .collect()
}

fn difference_counts(correlations: &[ProfileCorrelationRecord]) -> BTreeMap<String, u64> {
    let mut counts = ["matched", "additional", "conflict", "unobserved"]
        .map(|status| (status.to_owned(), 0))
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    for correlation in correlations {
        *counts.entry(correlation.status.clone()).or_insert(0) += 1;
    }
    counts
}

/// The sites one effective profile sees at one source with one specifier, and
/// the edges of those sites, whatever phase observed them.
struct CorrelatedSites<'a> {
    effective_profile_id: &'a str,
    source: &'a str,
    kind: &'a str,
    specifier: &'a str,
    sites: Vec<(&'a SiteRecord, usize)>,
    edges: Vec<(&'a str, usize)>,
}

/// The source, kind and specifier of a site. The sites that one effective
/// profile sees correlate when these agree.
pub(crate) fn correlated_fields<'a>(
    source: &'a str,
    kind: &'a str,
    specifier: Option<&'a str>,
) -> (&'a str, &'a str, &'a str) {
    (source, kind, specifier.unwrap_or_default())
}

/// Correlates `sites`, whose phases are `site_phases`, in correlation ID order.
pub(crate) fn correlate_sites<'a>(
    effective: &'a BTreeMap<&str, EffectiveProfile>,
    sites: &'a [SiteRecord],
    site_phases: &[usize],
    edges: &'a [EdgeRecord],
) -> Vec<ProfileCorrelationRecord> {
    let mut groups = Vec::<CorrelatedSites<'_>>::with_capacity(sites.len());
    let mut group_of_key = HashMap::with_capacity(sites.len());
    let mut group_of_site = HashMap::with_capacity(sites.len());
    for (site, &phase) in sites.iter().zip(site_phases) {
        let Some(profile) = effective.get(site.profile_id.as_str()) else {
            continue;
        };
        let fields = correlated_fields(&site.source, &site.kind, site.specifier.as_deref());
        let key = (profile.id.as_str(), fields);
        let group = *group_of_key.entry(key).or_insert_with(|| {
            let (source, kind, specifier) = fields;
            groups.push(CorrelatedSites {
                effective_profile_id: &profile.id,
                source,
                kind,
                specifier,
                sites: Vec::with_capacity(1),
                edges: Vec::new(),
            });
            groups.len() - 1
        });
        groups[group].sites.push((site, phase));
        group_of_site.insert(site.id.as_str(), group);
    }
    drop(group_of_key);
    for edge in edges {
        if let Some(site_id) = edge.site_id.as_deref()
            && let Some(&group) = group_of_site.get(site_id)
        {
            groups[group]
                .edges
                .push((&edge.id, phase_index(&edge.phase)));
        }
    }
    drop(group_of_site);
    let mut correlations =
        depgraph_protocol::parallel::map_all(&groups, ConditionCache::default, |cache, group| {
            correlation_record(group, cache)
        });
    correlations.sort_by(|left, right| left.id.cmp(&right.id));
    correlations
}

/// `items` by phase, each phase sorted and without repeats, leaving out the
/// phases without any `present` member.
fn strings_by_phase<'a>(
    items: impl Iterator<Item = (&'a str, usize)>,
    present: [bool; PHASES.len()],
) -> [Option<Vec<&'a str>>; PHASES.len()] {
    let mut by_phase = present.map(|present| present.then(Vec::new));
    for (item, phase) in items {
        by_phase[phase].get_or_insert_default().push(item);
    }
    for items in by_phase.iter_mut().flatten() {
        items.sort_unstable();
        items.dedup();
    }
    by_phase
}

fn record_by_phase(by_phase: [Option<Vec<&str>>; PHASES.len()]) -> BTreeMap<String, Vec<String>> {
    PHASES
        .into_iter()
        .zip(by_phase)
        .filter_map(|(phase, items)| Some((phase.to_owned(), owned_strings(items?))))
        .collect()
}

fn correlation_record(
    group: &CorrelatedSites<'_>,
    cache: &mut ConditionCache,
) -> ProfileCorrelationRecord {
    let present = std::array::from_fn(|phase| group.sites.iter().any(|(_, at)| *at == phase));
    let conditions: [Option<Value>; PHASES.len()] = std::array::from_fn(|phase| {
        present[phase].then(|| {
            cache.union(
                group
                    .sites
                    .iter()
                    .filter(|(_, at)| *at == phase)
                    .map(|(site, _)| &site.condition),
            )
        })
    });
    let targets = strings_by_phase(
        group.sites.iter().flat_map(|(site, phase)| {
            site.target_ids
                .iter()
                .map(|target| (target.as_str(), *phase))
        }),
        present,
    );
    let resolutions = strings_by_phase(
        group
            .sites
            .iter()
            .map(|(site, phase)| (site.resolution_status.as_str(), *phase)),
        present,
    );

    let mut differences = BTreeSet::new();
    let predicted = [SEMANTIC, STATIC].into_iter().find(|&phase| present[phase]);
    let observed = [BUILD, RUNTIME]
        .into_iter()
        .filter(|&phase| present[phase])
        .collect::<Vec<_>>();
    let status = match (predicted, observed.is_empty()) {
        (_, true) => {
            differences.insert("not_observed");
            "unobserved"
        }
        (None, false) => {
            differences.insert("observed_addition");
            "additional"
        }
        (Some(predicted), false) => {
            for observed in observed {
                if targets[observed] != targets[predicted] {
                    differences.insert("target_mismatch");
                }
                if conditions[observed] != conditions[predicted] {
                    differences.insert("condition_mismatch");
                }
                if resolutions[observed] != resolutions[predicted] {
                    differences.insert("resolution_mismatch");
                }
            }
            if differences.is_empty() {
                "matched"
            } else {
                "conflict"
            }
        }
    };
    if present[STATIC]
        && present[SEMANTIC]
        && (targets[STATIC] != targets[SEMANTIC] || conditions[STATIC] != conditions[SEMANTIC])
    {
        differences.insert("semantic_refinement");
    }

    let id = correlation_key(
        group.effective_profile_id,
        group.source,
        group.kind,
        group.specifier,
    );
    let diagnostic_id = (status == "conflict").then(|| {
        stable_id_from_value(
            "diagnostic",
            &json!({"code":"BUILD_EVIDENCE_CONFLICT","correlation_id":id}),
        )
    });
    ProfileCorrelationRecord {
        id,
        effective_profile_id: group.effective_profile_id.to_owned(),
        source: group.source.to_owned(),
        kind: group.kind.to_owned(),
        specifier: group.specifier.to_owned(),
        status: status.to_owned(),
        condition_union: cache.union(conditions.iter().flatten()),
        conditions_by_phase: PHASES
            .into_iter()
            .zip(conditions)
            .filter_map(|(phase, condition)| Some((phase.to_owned(), condition?)))
            .collect(),
        targets_by_phase: record_by_phase(targets),
        resolutions_by_phase: record_by_phase(resolutions),
        site_ids_by_phase: record_by_phase(strings_by_phase(
            group
                .sites
                .iter()
                .map(|(site, phase)| (site.id.as_str(), *phase)),
            present,
        )),
        edge_ids_by_phase: record_by_phase(strings_by_phase(
            group.edges.iter().copied(),
            [false; PHASES.len()],
        )),
        difference_reasons: owned_strings(differences),
        diagnostic_id,
    }
}

fn append_matrix_diagnostics(snapshot: &mut GraphSnapshot, matrix: &ProfileMatrixRecord) {
    let mut conflict_site_ids = HashSet::<&str>::new();
    for correlation in matrix.correlations.iter().filter(|correlation| {
        correlation.status == "conflict" && correlation.diagnostic_id.is_some()
    }) {
        for site_id in correlation.site_ids_by_phase.values().flatten() {
            conflict_site_ids.insert(site_id.as_str());
        }
    }
    let mut conflict_profile_ids = HashSet::<&str>::new();
    for entry in &matrix.entries {
        for conflict in &entry.axis_conflicts {
            conflict_profile_ids.insert(conflict.profile_id.as_str());
        }
    }
    if conflict_site_ids.is_empty() && conflict_profile_ids.is_empty() {
        return;
    }

    // Build conflict evidence lookup indexes in a single linear pass over the
    // existing evidence slice (before any diagnostic evidence is appended).
    let original_evidence_len = snapshot.evidence.len();
    let mut site_evidence_indices =
        HashMap::<String, Vec<usize>>::with_capacity(conflict_site_ids.len());
    let mut build_profile_evidence_indices =
        HashMap::<String, Vec<usize>>::with_capacity(conflict_profile_ids.len());
    for (index, evidence) in snapshot.evidence[..original_evidence_len]
        .iter()
        .enumerate()
    {
        if !conflict_site_ids.is_empty()
            && evidence.owner_type == "site"
            && conflict_site_ids.contains(evidence.owner_id.as_str())
        {
            site_evidence_indices
                .entry(evidence.owner_id.clone())
                .or_default()
                .push(index);
        }
        if !conflict_profile_ids.is_empty()
            && evidence.kind == "build"
            && let Some(profile_id) = evidence
                .properties
                .get("profile_id")
                .and_then(Value::as_str)
            && conflict_profile_ids.contains(profile_id)
        {
            build_profile_evidence_indices
                .entry(profile_id.to_owned())
                .or_default()
                .push(index);
        }
    }

    for correlation in matrix
        .correlations
        .iter()
        .filter(|correlation| correlation.status == "conflict")
    {
        let Some(id) = correlation.diagnostic_id.clone() else {
            continue;
        };
        let mut matched_indices = Vec::new();
        for site_id in correlation
            .site_ids_by_phase
            .values()
            .flatten()
            .collect::<BTreeSet<_>>()
        {
            if let Some(indices) = site_evidence_indices.get(site_id.as_str()) {
                matched_indices.extend_from_slice(indices);
            }
        }
        matched_indices.sort_unstable();
        let build_run_ids = matched_indices
            .iter()
            .filter_map(|&index| {
                let evidence = &snapshot.evidence[index];
                (evidence.kind == "build")
                    .then(|| {
                        evidence
                            .properties
                            .get("build_run_id")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .flatten()
            })
            .collect::<BTreeSet<_>>();
        snapshot.diagnostics.push(DiagnosticRecord {
            ordinal: 0,
            id: id.clone(),
            severity: "warning".to_owned(),
            code: "BUILD_EVIDENCE_CONFLICT".to_owned(),
            message: "observed dependency evidence conflicts with the selected static or semantic prediction".to_owned(),
            path: None,
            adapter: None,
            start_line: None,
            start_column: None,
            end_line: None,
            end_column: None,
            properties: json!({
                "profile_correlation_id": correlation.id,
                "profile_matrix_schema": PROFILE_MATRIX_SCHEMA_VERSION,
                "effective_profile_id": correlation.effective_profile_id,
                "build_run_id": build_run_ids.iter().next(),
                "build_run_ids": build_run_ids,
                "difference_reasons": correlation.difference_reasons,
                "conditions_by_phase": correlation.conditions_by_phase,
                "targets_by_phase": correlation.targets_by_phase,
                "site_ids_by_phase": correlation.site_ids_by_phase,
                "phases": correlation.site_ids_by_phase.keys().collect::<Vec<_>>(),
            }),
        });
        let matching = matched_indices
            .into_iter()
            .map(|index| snapshot.evidence[index].clone())
            .collect::<Vec<_>>();
        append_owned_evidence(snapshot, matching, &id);
    }
    for entry in &matrix.entries {
        for conflict in &entry.axis_conflicts {
            snapshot.diagnostics.push(DiagnosticRecord {
                ordinal: 0,
                id: conflict.diagnostic_id.clone(),
                severity: "warning".to_owned(),
                code: "PROFILE_MATRIX_PROFILE_CONFLICT".to_owned(),
                message: "child profile effective axes conflict with its declared parent profile"
                    .to_owned(),
                path: None,
                adapter: None,
                start_line: None,
                start_column: None,
                end_line: None,
                end_column: None,
                properties: json!({
                    "effective_profile_id":entry.id,
                    "profile_matrix_schema": PROFILE_MATRIX_SCHEMA_VERSION,
                    "effective_input_id":entry.effective_input_id,
                    "profile_id":conflict.profile_id,
                    "parent_profile_id":conflict.parent_profile_id,
                    "fields":conflict.fields,
                }),
            });
            let matching = build_profile_evidence_indices
                .get(&conflict.profile_id)
                .map(|indices| {
                    indices
                        .iter()
                        .map(|&index| snapshot.evidence[index].clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            append_owned_evidence(snapshot, matching, &conflict.diagnostic_id);
        }
    }
}

fn append_owned_evidence(
    snapshot: &mut GraphSnapshot,
    evidence: Vec<EvidenceRecord>,
    diagnostic_id: &str,
) {
    let mut seen = BTreeSet::new();
    for mut item in evidence {
        let identity = serde_json::to_string(&json!({
            "kind":item.kind,
            "extractor":item.extractor,
            "extractor_version":item.extractor_version,
            "path":item.path,
            "start_line":item.start_line,
            "start_column":item.start_column,
            "end_line":item.end_line,
            "end_column":item.end_column,
            "detail":item.detail,
            "properties":item.properties,
        }))
        .unwrap_or_default();
        if !seen.insert(identity) {
            continue;
        }
        item.owner_type = "diagnostic".to_owned();
        item.owner_id = diagnostic_id.to_owned();
        item.ordinal = seen.len().saturating_sub(1) as i64;
        snapshot.evidence.push(item);
    }
}

fn profile_axis_differences(child: &ProfileRecord, parent: &ProfileRecord) -> Vec<String> {
    let mut fields = Vec::new();
    if canonical_language(&child.language) != canonical_language(&parent.language) {
        fields.push("language".to_owned());
    }
    if child.target.is_some() && child.target != parent.target {
        fields.push("target".to_owned());
    }
    let mut child_features = child.features.clone();
    let mut parent_features = parent.features.clone();
    child_features.sort();
    child_features.dedup();
    parent_features.sort();
    parent_features.dedup();
    if child_features != parent_features {
        fields.push("features".to_owned());
    }
    if effective_environment(&child.environment) != effective_environment(&parent.environment) {
        fields.push("environment".to_owned());
    }
    fields
}

fn effective_environment(environment: &Value) -> Value {
    let mut environment = environment.as_object().cloned().unwrap_or_default();
    environment.remove("phase");
    Value::Object(environment)
}

fn profile_phases(profile: &ProfileRecord) -> BTreeSet<&'static str> {
    let mut phases = BTreeSet::new();
    if let Some(phase) = profile
        .properties
        .get("profile_phase")
        .and_then(Value::as_str)
    {
        phases.insert(PHASES[phase_index(phase)]);
    }
    if let Some(coverage) = &profile.coverage {
        for completeness in &coverage.completeness {
            if let Some(phase) = completeness_phase(completeness) {
                phases.insert(phase);
            }
        }
    }
    phases
}

fn completeness_phase(completeness: &str) -> Option<&'static str> {
    match completeness {
        "syntax-complete" => Some("static"),
        "semantic-complete" => Some("semantic"),
        "build-observed" => Some("build"),
        "runtime-observed" => Some("runtime"),
        _ => None,
    }
}

fn canonical_language(language: &str) -> &str {
    match language {
        "typescript" | "javascript" | "web" => "web",
        other => other,
    }
}

fn effective_profile_id(effective_input_id: &str) -> String {
    stable_id_from_value(
        "effective-profile",
        &json!({
            "schema_version": PROFILE_MATRIX_SCHEMA_VERSION,
            "effective_input_id": effective_input_id,
        }),
    )
}

fn correlation_key(
    effective_profile_id: &str,
    source: &str,
    kind: &str,
    specifier: &str,
) -> String {
    let mut hasher = Sha256::new();
    {
        let mut writer = Sha256BufferedWriter::new(&mut hasher);
        writer.write_bytes(b"{\"effective_profile_id\":");
        writer.write_json_str(effective_profile_id);
        writer.write_bytes(b",\"kind\":");
        writer.write_json_str(kind);
        writer.write_bytes(b",\"schema_version\":");
        writer.write_json_str(PROFILE_MATRIX_SCHEMA_VERSION);
        writer.write_bytes(b",\"source\":");
        writer.write_json_str(source);
        writer.write_bytes(b",\"specifier\":");
        writer.write_json_str(specifier);
        writer.write_bytes(b"}");
        writer.finish();
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity("profile-correlation:sha256:".len() + 64);
    out.push_str("profile-correlation:sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

// Keep repeated conditions compact without retaining an unbounded second copy
// of graphs whose conditions are all distinct. Keys preserve JSON field order,
// which is part of the existing condition sorting contract.
#[derive(Default)]
struct ConditionCache {
    canonical: HashMap<String, Option<Condition>>,
}

impl ConditionCache {
    fn canonicalize(&mut self, value: &Value) -> Option<Condition> {
        let key = serde_json::to_string(value).unwrap_or_default();
        if let Some(condition) = self.canonical.get(&key) {
            return condition.clone();
        }
        let condition = serde_json::from_value::<Condition>(value.clone())
            .ok()
            .map(Condition::canonicalize);
        if self.canonical.len() < 1_024 && key.len() <= 4_096 {
            self.canonical.insert(key, condition.clone());
        }
        condition
    }

    fn union<'a>(&mut self, values: impl IntoIterator<Item = &'a Value>) -> Value {
        let mut conditions = BTreeMap::new();
        for value in values {
            // A true operand determines the union. Avoid parsing, cloning and
            // retaining millions of identical unconditional expressions.
            if value.get("op").and_then(Value::as_str) == Some("all")
                && value
                    .get("conditions")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
            {
                return json!({"op":"all","conditions":[]});
            }
            let Some(condition) = self.canonicalize(value) else {
                continue;
            };
            if matches!(&condition, Condition::All { conditions } if conditions.is_empty()) {
                return json!({"op":"all","conditions":[]});
            }
            let key = serde_json::to_string(&condition).unwrap_or_default();
            conditions.entry(key).or_insert(condition);
        }
        let mut conditions = conditions.into_values().collect::<Vec<_>>();
        conditions.dedup();
        let union = match conditions.len() {
            0 => Condition::default(),
            1 => conditions.pop().unwrap_or_default(),
            _ => Condition::Any { conditions }.canonicalize(),
        };
        serde_json::to_value(union).unwrap_or_else(|_| json!({"op":"all","conditions":[]}))
    }
}

pub fn correlation_for_edge<'a>(
    matrix: &'a ProfileMatrixRecord,
    edge_id: &str,
) -> Option<&'a ProfileCorrelationRecord> {
    matrix.correlations.iter().find(|correlation| {
        correlation.edge_ids_by_phase.values().any(|edges| {
            edges
                .binary_search_by(|edge| edge.as_str().cmp(edge_id))
                .is_ok()
        })
    })
}

pub fn correlation_for_site<'a>(
    matrix: &'a ProfileMatrixRecord,
    site_id: &str,
) -> Option<&'a ProfileCorrelationRecord> {
    matrix.correlations.iter().find(|correlation| {
        correlation.site_ids_by_phase.values().any(|sites| {
            sites
                .binary_search_by(|site| site.as_str().cmp(site_id))
                .is_ok()
        })
    })
}

pub fn phase_coverage_for_effective_profile(
    matrix: &ProfileMatrixRecord,
    effective_profile_id: &str,
) -> BTreeMap<String, PhaseCoverageRecord> {
    matrix
        .entries
        .iter()
        .find(|entry| entry.id == effective_profile_id)
        .map(|entry| entry.phase_coverage.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoverageRecord, ScanRecord};

    // Freeze the original normalization contract independently of the cache,
    // early true exit and borrowed aggregation used by the production path.
    fn legacy_union(values: &[Value]) -> Value {
        let mut conditions = values
            .iter()
            .filter_map(|value| serde_json::from_value::<Condition>(value.clone()).ok())
            .map(Condition::canonicalize)
            .collect::<Vec<_>>();
        conditions.sort_by_key(|condition| serde_json::to_string(condition).unwrap());
        conditions.dedup();
        let union = match conditions.len() {
            0 => Condition::default(),
            1 => conditions.pop().unwrap(),
            _ => Condition::Any { conditions }.canonicalize(),
        };
        serde_json::to_value(union).unwrap()
    }

    #[test]
    fn condition_unions_preserve_legacy_bytes_and_site_normalization() {
        let cases = vec![
            json!({"op":"all","conditions":[]}),
            json!({"op":"any","conditions":[]}),
            json!({"op":"eq","key":"mode","value":"test"}),
            json!({"op":"in","key":"mode","values":["test"]}),
            json!({"op":"in","key":"mode","values":["b","a","b"]}),
            json!({"op":"defined","key":"mode"}),
            json!({"op":"not","condition":{"op":"not","condition":{
                "op":"eq","key":"mode","value":"test"
            }}}),
            json!({"op":"all","conditions":[
                {"op":"all","conditions":[]},
                {"op":"defined","key":"mode"}
            ]}),
            json!({"op":"any","conditions":[
                {"op":"any","conditions":[]},
                {"op":"defined","key":"mode"}
            ]}),
            json!({"op":"any","conditions":[
                {"op":"defined","key":"mode"},
                {"op":"all","conditions":[]}
            ]}),
            json!({"op":"all","conditions":[],"extra":true}),
            json!({"op":"all","conditions":"invalid"}),
            json!({"op":"unknown"}),
            Value::Null,
            serde_json::from_str(r#"{"op":"eq","key":"object","value":{"a":1,"b":2}}"#).unwrap(),
            serde_json::from_str(r#"{"op":"eq","key":"object","value":{"b":2,"a":1}}"#).unwrap(),
        ];
        let mut cache = ConditionCache::default();
        assert_eq!(cache.union(std::iter::empty()), legacy_union(&[]));
        for left in &cases {
            for right in &cases {
                for extra in &cases {
                    let values = vec![left.clone(), right.clone(), left.clone(), extra.clone()];
                    let expected = serde_json::to_string(&legacy_union(&values)).unwrap();
                    assert_eq!(
                        serde_json::to_string(&cache.union(&values)).unwrap(),
                        expected
                    );
                    let normalized_sites = values
                        .iter()
                        .map(|value| {
                            serde_json::from_value::<Condition>(value.clone())
                                .map(|condition| {
                                    serde_json::to_value(condition.canonicalize()).unwrap()
                                })
                                .unwrap_or_else(|_| value.clone())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        serde_json::to_string(&legacy_union(&normalized_sites)).unwrap(),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn base_refresh_preserves_diagnostic_emission_order_and_ordinals() {
        let diagnostic = |ordinal, id: &str| DiagnosticRecord {
            ordinal,
            id: id.to_owned(),
            severity: "warning".to_owned(),
            code: "FIXTURE".to_owned(),
            message: id.to_owned(),
            path: None,
            adapter: None,
            start_line: None,
            start_column: None,
            end_line: None,
            end_column: None,
            properties: json!({}),
        };
        let mut snapshot = GraphSnapshot {
            scan: ScanRecord {
                id: "scan".to_owned(),
                root: "/fixture".to_owned(),
                status: "completed".to_owned(),
                strict: false,
                started_at: "now".to_owned(),
                completed_at: Some("now".to_owned()),
                project_code_executed: false,
                error: None,
                parent_snapshot_id: None,
                source_revision: None,
                health_policy_config_digest: None,
                health_analyzer_version: None,
                health_finding_contract_version: None,
            },
            profiles: Vec::new(),
            nodes: Vec::new(),
            sites: Vec::new(),
            edges: Vec::new(),
            evidence: Vec::new(),
            diagnostics: vec![diagnostic(4, "diagnostic:z"), diagnostic(9, "diagnostic:a")],
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        };

        refresh_profile_matrix(&mut snapshot, false);
        assert_eq!(
            snapshot
                .diagnostics
                .iter()
                .map(|item| (item.id.as_str(), item.ordinal))
                .collect::<Vec<_>>(),
            [("diagnostic:z", 4), ("diagnostic:a", 9)]
        );

        refresh_profile_matrix(&mut snapshot, true);
        assert_eq!(
            snapshot
                .diagnostics
                .iter()
                .map(|item| (item.id.as_str(), item.ordinal))
                .collect::<Vec<_>>(),
            [("diagnostic:a", 0), ("diagnostic:z", 1)]
        );
    }

    #[test]
    fn streaming_correlation_key_matches_canonical_json_reference() {
        for effective_profile_id in ["profile:a", "profile:\"quoted\"\\雪"] {
            for specifier in ["", "./dep", "pkg/sub\"path\\雪\nline"] {
                let expected = depgraph_protocol::stable_id_from_value(
                    "profile-correlation",
                    &json!({
                        "schema_version": PROFILE_MATRIX_SCHEMA_VERSION,
                        "effective_profile_id": effective_profile_id,
                        "source": "node:file:src/app.ts",
                        "kind": "imports",
                        "specifier": specifier,
                    }),
                );
                assert_eq!(
                    correlation_key(
                        effective_profile_id,
                        "node:file:src/app.ts",
                        "imports",
                        specifier,
                    ),
                    expected
                );
            }
        }
    }
}
