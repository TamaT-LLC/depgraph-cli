use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use depgraph_protocol::{Condition, stable_id_from_value};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{DiagnosticRecord, EvidenceRecord, GraphSnapshot, ProfileRecord, SiteRecord};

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
    sites: u64,
    edges: u64,
    evidence: u64,
    resolved: u64,
    candidates: u64,
    external: u64,
    unresolved: u64,
    completeness: BTreeSet<String>,
}

impl PhaseCoverageBuilder {
    fn add_site(&mut self, site: &SiteRecord) {
        self.sites = self.sites.saturating_add(1);
        match site.resolution_status.as_str() {
            "resolved" => self.resolved = self.resolved.saturating_add(1),
            "candidates" => self.candidates = self.candidates.saturating_add(1),
            "external" => self.external = self.external.saturating_add(1),
            "unresolved" => self.unresolved = self.unresolved.saturating_add(1),
            _ => {}
        }
    }

    fn finish(self) -> PhaseCoverageRecord {
        PhaseCoverageRecord {
            profile_ids: self.profile_ids.into_iter().collect(),
            sites: self.sites,
            edges: self.edges,
            evidence: self.evidence,
            resolved: self.resolved,
            candidates: self.candidates,
            external: self.external,
            unresolved: self.unresolved,
            completeness: self.completeness.into_iter().collect(),
        }
    }
}

#[derive(Default)]
struct EntryBuilder<'a> {
    effective_input_id: String,
    language: String,
    profile_ids: BTreeSet<String>,
    parent_profile_ids: BTreeSet<String>,
    phases: BTreeSet<String>,
    has_site: bool,
    conditions: Vec<&'a Value>,
    phase_coverage: BTreeMap<String, PhaseCoverageBuilder>,
    selection_reasons: BTreeSet<String>,
    axis_conflicts: Vec<ProfileAxisConflictRecord>,
}

#[derive(Default)]
struct CorrelationBuilder<'a> {
    effective_profile_id: String,
    source: &'a str,
    kind: &'a str,
    specifier: &'a str,
    conditions: BTreeMap<&'static str, Vec<&'a Value>>,
    targets: BTreeMap<&'static str, BTreeSet<&'a str>>,
    resolutions: BTreeMap<&'static str, BTreeSet<&'a str>>,
    site_ids: BTreeMap<&'static str, BTreeSet<&'a str>>,
    edge_ids: BTreeMap<&'static str, BTreeSet<&'a str>>,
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
    let has_observed_sites = snapshot.evidence.iter().any(|evidence| {
        evidence.owner_type == "site" && matches!(evidence.kind.as_str(), "build" | "runtime")
    });
    refresh_profile_matrix_inner(snapshot, false, has_observed_sites);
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
    let evidence_order = |left: &EvidenceRecord, right: &EvidenceRecord| {
        left.owner_type
            .cmp(&right.owner_type)
            .then(left.owner_id.cmp(&right.owner_id))
            .then(left.ordinal.cmp(&right.ordinal))
    };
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

fn build_profile_matrix(snapshot: &GraphSnapshot, include_graph: bool) -> ProfileMatrixRecord {
    let sites = if include_graph {
        snapshot.sites.as_slice()
    } else {
        &[]
    };
    let edges = if include_graph {
        snapshot.edges.as_slice()
    } else {
        &[]
    };
    let evidence_records = if include_graph {
        snapshot.evidence.as_slice()
    } else {
        &[]
    };
    let profiles = snapshot
        .profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile))
        .collect::<BTreeMap<_, _>>();
    let mut profile_effective = BTreeMap::<String, String>::new();
    for profile in &snapshot.profiles {
        let effective_input_id = declared_parent_profile_id(profile)
            .and_then(|parent| profiles.get(parent).copied())
            .map(canonical_effective_input_id)
            .unwrap_or_else(|| canonical_effective_input_id(profile));
        profile_effective.insert(profile.id.clone(), effective_input_id);
    }

    let effective_profile_ids = profile_effective
        .values()
        .map(|id| (id.as_str(), effective_profile_id(id)))
        .collect::<BTreeMap<_, _>>();
    let mut condition_cache = ConditionCache::default();
    let mut entries = BTreeMap::<String, EntryBuilder>::new();
    let mut global_phase = BTreeMap::<String, PhaseCoverageBuilder>::new();
    for profile in &snapshot.profiles {
        let effective_input_id = profile_effective
            .get(&profile.id)
            .cloned()
            .unwrap_or_else(|| canonical_effective_input_id(profile));
        let entry = entries
            .entry(effective_input_id.clone())
            .or_insert_with(|| EntryBuilder {
                effective_input_id,
                language: canonical_language(&profile.language).to_owned(),
                ..EntryBuilder::default()
            });
        entry.profile_ids.insert(profile.id.clone());
        if let Some(parent) = declared_parent_profile_id(profile) {
            entry.parent_profile_ids.insert(parent.to_owned());
            entry
                .selection_reasons
                .insert("parent-effective-input".to_owned());
            if let Some(parent_profile) = profiles.get(parent).copied() {
                let fields = profile_axis_differences(profile, parent_profile);
                if !fields.is_empty() {
                    let diagnostic_id = stable_id_from_value(
                        "diagnostic",
                        &json!({
                            "code":"PROFILE_MATRIX_PROFILE_CONFLICT",
                            "profile_id":profile.id,
                            "parent_profile_id":parent,
                            "fields":fields,
                        }),
                    );
                    entry.axis_conflicts.push(ProfileAxisConflictRecord {
                        profile_id: profile.id.clone(),
                        parent_profile_id: parent.to_owned(),
                        fields,
                        diagnostic_id,
                    });
                }
            }
        } else {
            entry
                .selection_reasons
                .insert("direct-effective-input".to_owned());
        }
        for phase in profile_phases(profile) {
            entry.phases.insert(phase.to_owned());
            entry
                .phase_coverage
                .entry(phase.clone())
                .or_default()
                .profile_ids
                .insert(profile.id.clone());
            global_phase
                .entry(phase)
                .or_default()
                .profile_ids
                .insert(profile.id.clone());
        }
        if let Some(coverage) = &profile.coverage {
            for completeness in &coverage.completeness {
                if let Some(phase) = completeness_phase(completeness) {
                    entry
                        .phase_coverage
                        .entry(phase.to_owned())
                        .or_default()
                        .completeness
                        .insert(completeness.clone());
                    global_phase
                        .entry(phase.to_owned())
                        .or_default()
                        .completeness
                        .insert(completeness.clone());
                }
            }
        }
    }

    let mut evidence_phase = HashMap::<&str, (i64, &str)>::with_capacity(sites.len());
    for evidence in evidence_records {
        if evidence.owner_type != "site" {
            continue;
        }
        let phase = evidence_kind_phase(&evidence.kind);
        let key = evidence.owner_id.as_str();
        match evidence_phase.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut existing) => {
                if evidence.ordinal < existing.get().0 {
                    existing.insert((evidence.ordinal, phase));
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((evidence.ordinal, phase));
            }
        }
    }

    let mut correlation_builders = Vec::<CorrelationBuilder<'_>>::with_capacity(sites.len());
    let mut correlation_index =
        HashMap::<(&str, &str, &str, &str), usize>::with_capacity(sites.len());
    let mut site_correlations = HashMap::<&str, usize>::with_capacity(sites.len());
    for site in sites {
        let phase = evidence_phase
            .get(site.id.as_str())
            .map(|(_, phase)| *phase)
            .unwrap_or("static");
        let Some(effective_input_id) = profile_effective.get(&site.profile_id) else {
            continue;
        };
        let effective_profile_id = &effective_profile_ids[effective_input_id.as_str()];
        let specifier = site.specifier.as_deref().unwrap_or_default();
        let group_key = (
            effective_profile_id.as_str(),
            site.source.as_str(),
            site.kind.as_str(),
            specifier,
        );
        let index = *correlation_index.entry(group_key).or_insert_with(|| {
            let next = correlation_builders.len();
            correlation_builders.push(CorrelationBuilder {
                effective_profile_id: effective_profile_id.clone(),
                source: site.source.as_str(),
                kind: site.kind.as_str(),
                specifier,
                ..CorrelationBuilder::default()
            });
            next
        });
        site_correlations.insert(site.id.as_str(), index);
        let correlation = &mut correlation_builders[index];
        correlation
            .conditions
            .entry(phase)
            .or_default()
            .push(&site.condition);
        correlation
            .targets
            .entry(phase)
            .or_default()
            .extend(site.target_ids.iter().map(String::as_str));
        correlation
            .resolutions
            .entry(phase)
            .or_default()
            .insert(site.resolution_status.as_str());
        correlation
            .site_ids
            .entry(phase)
            .or_default()
            .insert(site.id.as_str());
        if let Some(entry) = entries.get_mut(effective_input_id) {
            entry.phases.insert(phase.to_owned());
            if !entry.has_site {
                entry.has_site = true;
                entry.conditions.clear();
            }
            let coverage = entry.phase_coverage.entry(phase.to_owned()).or_default();
            coverage.profile_ids.insert(site.profile_id.clone());
            coverage.add_site(site);
        }
        let coverage = global_phase.entry(phase.to_owned()).or_default();
        coverage.profile_ids.insert(site.profile_id.clone());
        coverage.add_site(site);
    }

    drop(evidence_phase);
    drop(correlation_index);

    for edge in edges {
        let phase = canonical_phase(&edge.phase);
        if let Some(effective_input_id) = profile_effective.get(&edge.profile_id) {
            if let Some(entry) = entries.get_mut(effective_input_id) {
                entry.phases.insert(phase.to_owned());
                if !entry.has_site {
                    entry.conditions.push(&edge.condition);
                }
                let coverage = entry.phase_coverage.entry(phase.to_owned()).or_default();
                coverage.profile_ids.insert(edge.profile_id.clone());
                coverage.edges = coverage.edges.saturating_add(1);
            }
            let coverage = global_phase.entry(phase.to_owned()).or_default();
            coverage.profile_ids.insert(edge.profile_id.clone());
            coverage.edges = coverage.edges.saturating_add(1);
        }
        if let Some(site_id) = edge.site_id.as_deref()
            && let Some(&index) = site_correlations.get(site_id)
        {
            correlation_builders[index]
                .edge_ids
                .entry(phase)
                .or_default()
                .insert(edge.id.as_str());
        }
    }

    drop(site_correlations);

    let mut site_profiles = HashMap::<&str, &str>::with_capacity(sites.len());
    for site in sites {
        site_profiles.insert(site.id.as_str(), site.profile_id.as_str());
    }
    let mut edge_profiles = HashMap::<&str, &str>::with_capacity(edges.len());
    for edge in edges {
        edge_profiles.insert(edge.id.as_str(), edge.profile_id.as_str());
    }
    for evidence in evidence_records {
        let profile_id = match evidence.owner_type.as_str() {
            "site" => site_profiles.get(evidence.owner_id.as_str()),
            "edge" => edge_profiles.get(evidence.owner_id.as_str()),
            _ => None,
        };
        let Some(&profile_id) = profile_id else {
            continue;
        };
        let phase = evidence_kind_phase(&evidence.kind);
        if let Some(effective_input_id) = profile_effective.get(profile_id)
            && let Some(entry) = entries.get_mut(effective_input_id)
        {
            let coverage = entry.phase_coverage.entry(phase.to_owned()).or_default();
            coverage.profile_ids.insert(profile_id.to_owned());
            coverage.evidence = coverage.evidence.saturating_add(1);
        }
        let coverage = global_phase.entry(phase.to_owned()).or_default();
        coverage.profile_ids.insert(profile_id.to_owned());
        coverage.evidence = coverage.evidence.saturating_add(1);
    }

    drop(site_profiles);
    drop(edge_profiles);

    let mut correlation_records = correlation_builders
        .into_iter()
        .map(|builder| finish_correlation(builder, &mut condition_cache))
        .collect::<Vec<_>>();
    correlation_records.sort_by(|left, right| left.id.cmp(&right.id));
    let correlations_by_entry = correlation_records.iter().fold(
        HashMap::<&str, Vec<&Value>>::with_capacity(entries.len()),
        |mut map, correlation| {
            map.entry(correlation.effective_profile_id.as_str())
                .or_default()
                .push(&correlation.condition_union);
            map
        },
    );

    let mut entry_records = entries
        .into_values()
        .map(|entry| {
            let id = effective_profile_id(&entry.effective_input_id);
            let mut axis_conflicts = entry.axis_conflicts;
            axis_conflicts.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
            let conditions = correlations_by_entry
                .get(id.as_str())
                .unwrap_or(&entry.conditions);
            ProfileMatrixEntryRecord {
                id,
                effective_input_id: entry.effective_input_id,
                language: entry.language,
                profile_ids: entry.profile_ids.into_iter().collect(),
                parent_profile_ids: entry.parent_profile_ids.into_iter().collect(),
                phases: entry.phases.into_iter().collect(),
                condition_union: condition_cache.union(conditions.iter().copied()),
                phase_coverage: entry
                    .phase_coverage
                    .into_iter()
                    .map(|(phase, coverage)| (phase, coverage.finish()))
                    .collect(),
                selection_reasons: entry.selection_reasons.into_iter().collect(),
                axis_conflicts,
            }
        })
        .collect::<Vec<_>>();
    entry_records.sort_by(|left, right| left.id.cmp(&right.id));

    let mut difference_counts = BTreeMap::new();
    for correlation in &correlation_records {
        *difference_counts
            .entry(correlation.status.clone())
            .or_insert(0_u64) += 1;
    }
    for status in ["matched", "additional", "conflict", "unobserved"] {
        difference_counts.entry(status.to_owned()).or_insert(0);
    }
    ProfileMatrixRecord {
        schema_version: PROFILE_MATRIX_SCHEMA_VERSION.to_owned(),
        entries: entry_records,
        correlations: correlation_records,
        phase_coverage: global_phase
            .into_iter()
            .map(|(phase, coverage)| (phase, coverage.finish()))
            .collect(),
        difference_counts,
    }
}

fn finish_correlation(
    builder: CorrelationBuilder<'_>,
    condition_cache: &mut ConditionCache,
) -> ProfileCorrelationRecord {
    let conditions_by_phase = builder
        .conditions
        .iter()
        .map(|(phase, conditions)| {
            (
                (*phase).to_owned(),
                condition_cache.union(conditions.iter().copied()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let predicted_phase = if builder.targets.contains_key("semantic") {
        Some("semantic")
    } else if builder.targets.contains_key("static") {
        Some("static")
    } else {
        None
    };
    let observed_phases = ["build", "runtime"]
        .into_iter()
        .filter(|phase| builder.targets.contains_key(*phase))
        .collect::<Vec<_>>();
    let mut differences = BTreeSet::new();
    let status = match (predicted_phase, observed_phases.is_empty()) {
        (None, false) => {
            differences.insert("observed_addition".to_owned());
            "additional"
        }
        (Some(_), true) => {
            differences.insert("not_observed".to_owned());
            "unobserved"
        }
        (None, true) => {
            differences.insert("not_observed".to_owned());
            "unobserved"
        }
        (Some(predicted), false) => {
            let expected_targets = builder.targets.get(predicted).cloned().unwrap_or_default();
            let expected_condition = conditions_by_phase.get(predicted);
            let expected_resolution = builder
                .resolutions
                .get(predicted)
                .cloned()
                .unwrap_or_default();
            for observed in observed_phases {
                if builder.targets.get(observed) != Some(&expected_targets) {
                    differences.insert("target_mismatch".to_owned());
                }
                if conditions_by_phase.get(observed) != expected_condition {
                    differences.insert("condition_mismatch".to_owned());
                }
                if builder.resolutions.get(observed) != Some(&expected_resolution) {
                    differences.insert("resolution_mismatch".to_owned());
                }
            }
            if differences.is_empty() {
                "matched"
            } else {
                "conflict"
            }
        }
    }
    .to_owned();
    if builder.targets.contains_key("static") && builder.targets.contains_key("semantic") {
        let static_condition = conditions_by_phase.get("static");
        let semantic_condition = conditions_by_phase.get("semantic");
        if builder.targets.get("static") != builder.targets.get("semantic")
            || static_condition != semantic_condition
        {
            differences.insert("semantic_refinement".to_owned());
        }
    }
    let id = correlation_key(
        &builder.effective_profile_id,
        builder.source,
        builder.kind,
        builder.specifier,
    );
    let diagnostic_id = (status == "conflict").then(|| {
        stable_id_from_value(
            "diagnostic",
            &json!({"code":"BUILD_EVIDENCE_CONFLICT","correlation_id":id}),
        )
    });
    ProfileCorrelationRecord {
        id,
        effective_profile_id: builder.effective_profile_id,
        source: builder.source.to_owned(),
        kind: builder.kind.to_owned(),
        specifier: builder.specifier.to_owned(),
        status,
        condition_union: condition_cache.union(conditions_by_phase.values()),
        conditions_by_phase,
        targets_by_phase: builder
            .targets
            .into_iter()
            .map(|(phase, values)| {
                (
                    phase.to_owned(),
                    values.into_iter().map(str::to_owned).collect(),
                )
            })
            .collect(),
        resolutions_by_phase: builder
            .resolutions
            .into_iter()
            .map(|(phase, values)| {
                (
                    phase.to_owned(),
                    values.into_iter().map(str::to_owned).collect(),
                )
            })
            .collect(),
        site_ids_by_phase: builder
            .site_ids
            .into_iter()
            .map(|(phase, values)| {
                (
                    phase.to_owned(),
                    values.into_iter().map(str::to_owned).collect(),
                )
            })
            .collect(),
        edge_ids_by_phase: builder
            .edge_ids
            .into_iter()
            .map(|(phase, values)| {
                (
                    phase.to_owned(),
                    values.into_iter().map(str::to_owned).collect(),
                )
            })
            .collect(),
        difference_reasons: differences.into_iter().collect(),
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

fn profile_phases(profile: &ProfileRecord) -> BTreeSet<String> {
    let mut phases = BTreeSet::new();
    if let Some(phase) = profile
        .properties
        .get("profile_phase")
        .and_then(Value::as_str)
    {
        phases.insert(canonical_phase(phase).to_owned());
    }
    if let Some(coverage) = &profile.coverage {
        for completeness in &coverage.completeness {
            if let Some(phase) = completeness_phase(completeness) {
                phases.insert(phase.to_owned());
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

fn evidence_kind_phase(kind: &str) -> &'static str {
    match kind {
        "semantic" => "semantic",
        "build" => "build",
        "runtime" => "runtime",
        _ => "static",
    }
}

fn canonical_phase(phase: &str) -> &'static str {
    match phase {
        "semantic" => "semantic",
        "build" => "build",
        "runtime" => "runtime",
        _ => "static",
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
        let mut writer = crate::snapshot::Sha256BufferedWriter::new(&mut hasher);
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
