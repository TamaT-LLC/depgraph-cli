use crate::{
    CompletenessLevel, Condition, DependencySite, Diagnostic, Evidence, EvidenceKind,
    ExpandedEvidence, GraphEdge, GraphNode, PROTOCOL_VERSION, Phase, Precision, Profile,
    ProtocolEvent, ResolutionStatus,
    cross_language::{
        claims_cross_language, is_cross_language_artifact_evidence, validate_cross_language_maps,
    },
    parallel::{both, check_all, map_all},
    stable_id::{
        Sha256Writer, canonical_json_sha256, format_stable_id, matches_stable_id,
        write_canonical_condition, write_canonical_json, write_json_str,
    },
    stable_id_from_value,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};
use std::fmt;
use std::io::{BufRead, Write as _};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Maximum accepted size of one NDJSON event, excluding the newline.
pub const MAX_EVENT_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("failed to read protocol stream at line {line}: {source}")]
    Io {
        line: usize,
        #[source]
        source: std::io::Error,
    },
    #[error("protocol event at line {line} exceeds {limit} bytes")]
    LineTooLong { line: usize, limit: usize },
    #[error("invalid JSON protocol event at line {line}: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported protocol version {found:?}; expected {expected:?}")]
    UnsupportedVersion {
        expected: &'static str,
        found: String,
    },
    #[error("protocol stream must start with scan_started, found {found}")]
    MissingScanStarted { found: &'static str },
    #[error("event {found} is not allowed after scan_completed")]
    EventAfterScanCompleted { found: &'static str },
    #[error("duplicate scan_started event")]
    DuplicateScanStarted,
    #[error("scan metadata field {field} changed from {expected:?} to {found:?}")]
    MetadataChanged {
        field: &'static str,
        expected: String,
        found: String,
    },
    #[error("event seq must increase strictly; previous={previous}, found={found}")]
    NonMonotonicSequence { previous: u64, found: u64 },
    #[error("{entity} {id:?} was upserted with conflicting content")]
    ConflictingUpsert { entity: &'static str, id: String },
    #[error("profile {profile_id:?} must be declared before {event}")]
    UndeclaredProfile {
        profile_id: String,
        event: &'static str,
    },
    #[error("profile {profile_id:?} already completed before {event}")]
    ProfileAlreadyCompleted {
        profile_id: String,
        event: &'static str,
    },
    #[error("profile {profile_id:?} completed more than once")]
    DuplicateProfileCompletion { profile_id: String },
    #[error("scan_completed arrived before profiles completed: {profile_ids:?}")]
    UncompletedProfiles { profile_ids: Vec<String> },
    #[error("protocol stream ended before scan_completed")]
    IncompleteStream,
    #[error(
        "strict safe-scan validation requires safe_mode=true and project_code_executed=false; found safe_mode={safe_mode}, project_code_executed={project_code_executed}"
    )]
    UnsafeScanMode {
        safe_mode: bool,
        project_code_executed: bool,
    },
    #[error("event {found} is not allowed after profile completion has begun")]
    PayloadAfterProfileCompletion { found: &'static str },
    #[error("protocol path {path:?} escapes scan root {root:?}")]
    UnsafePath { path: String, root: String },
    #[error("decoding the compact evidence encoding would add more than {limit} bytes")]
    ExpansionLimit { limit: usize },
    #[error("protocol invariant failed: {0}")]
    Invariant(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamState {
    AwaitingStart,
    Scanning,
    Completed,
}

/// Selects whether the validator accepts every protocol-v1 execution mode or
/// only the safe static-scan contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ValidationPolicy {
    #[default]
    Compatible,
    SafeScan,
}

#[derive(Clone, Debug)]
struct StreamIdentity {
    scan_id: String,
    adapter: String,
    adapter_version: String,
}

/// Incremental state-machine validator for one worker's event stream.
#[derive(Debug)]
pub struct ProtocolValidator {
    policy: ValidationPolicy,
    state: StreamState,
    identity: Option<StreamIdentity>,
    last_seq: Option<u64>,
    root: Option<PathBuf>,
    canonical_root: Option<PathBuf>,
    validated_paths: HashSet<String>,
    safe_mode: bool,
    project_code_executed: bool,
    payload_closed: bool,
    retain_graph_events: bool,
    events: Vec<ProtocolEvent>,
    profiles: BTreeMap<String, Profile>,
    completed_profiles: BTreeSet<String>,
    profile_coverage: BTreeMap<String, crate::Coverage>,
    nodes: BTreeMap<String, GraphNode>,
    edges: BTreeMap<String, GraphEdge>,
    sites: BTreeMap<String, DependencySite>,
    diagnostics: BTreeMap<String, Diagnostic>,
}

impl Default for ProtocolValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolValidator {
    #[must_use]
    pub fn new() -> Self {
        Self::with_policy(ValidationPolicy::Compatible)
    }

    /// Creates a validator that requires the worker to declare a safe scan and
    /// to report that no project code was executed.
    #[must_use]
    pub fn for_safe_scan() -> Self {
        Self::with_policy(ValidationPolicy::SafeScan)
    }

    #[must_use]
    pub fn with_policy(policy: ValidationPolicy) -> Self {
        Self {
            policy,
            state: StreamState::AwaitingStart,
            identity: None,
            last_seq: None,
            root: None,
            canonical_root: None,
            validated_paths: HashSet::new(),
            safe_mode: false,
            project_code_executed: false,
            payload_closed: false,
            retain_graph_events: true,
            events: Vec::new(),
            profiles: BTreeMap::new(),
            completed_profiles: BTreeSet::new(),
            profile_coverage: BTreeMap::new(),
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            sites: BTreeMap::new(),
            diagnostics: BTreeMap::new(),
        }
    }

    /// Stops retaining node, edge, dependency-site, and diagnostic events in
    /// [`Self::validated_events`] and [`ValidatedProtocol::events`]. Their
    /// validated objects stay in the upsert maps, so every check is unchanged.
    /// Use this with [`Self::push_observed`] when the caller keeps its own
    /// compact copy of the stream: a large stream otherwise holds every graph
    /// object twice while it is validated (#598).
    #[must_use]
    pub fn without_graph_event_retention(mut self) -> Self {
        self.retain_graph_events = false;
        self
    }

    /// Returns the canonicalized prefix accepted so far. This is intended for
    /// evidence stores that retain a worker's valid output when the process
    /// crashes or the stream is truncated before `scan_completed`.
    #[must_use]
    pub fn validated_events(&self) -> &[ProtocolEvent] {
        &self.events
    }

    /// The events of [`Self::validated_events`], without copying them.
    #[must_use]
    pub fn into_validated_events(self) -> Vec<ProtocolEvent> {
        self.events
    }

    /// Returns an accepted dependency site by ID.
    #[must_use]
    pub fn dependency_site(&self, id: &str) -> Option<&DependencySite> {
        self.sites.get(id)
    }

    /// Expands one `compact-evidence-v1` event with `decoder`, then validates
    /// and records it like [`Self::push`]. Use this only for a worker that was
    /// asked for the compact encoding; [`Self::push`] rejects its edges that
    /// omit evidence.
    pub fn push_compact(
        &mut self,
        decoder: &mut crate::CompactEvidenceDecoder,
        mut event: ProtocolEvent,
    ) -> Result<(), ProtocolError> {
        decoder.decode(&mut event, |site_id| self.sites.get(site_id))?;
        self.push(event)
    }

    /// Validates and records one event. Conditions are canonicalized before
    /// conflict detection so semantically equivalent commutative expressions
    /// do not create false conflicts.
    pub fn push(&mut self, event: ProtocolEvent) -> Result<(), ProtocolError> {
        self.push_observed(event, |_| {})
    }

    /// Validates and records one event like [`Self::push`], then passes the
    /// accepted, canonicalized event to `observe`. A rejected event is never
    /// observed.
    pub fn push_observed(
        &mut self,
        event: ProtocolEvent,
        observe: impl FnOnce(&ProtocolEvent),
    ) -> Result<(), ProtocolError> {
        self.push_expanded(event, ExpandedEvidence::COMPLETE, observe)
    }

    /// Validates and records an event of [`crate::CompactProfiles::expand`]
    /// like [`Self::push_observed`]. An edge that stands for the evidence of
    /// its site is validated like the edge with that evidence, but observed and
    /// recorded without: most edges of a large stream repeat what their site
    /// says. [`crate::evidence_site`] must have accepted the site.
    pub fn push_expanded(
        &mut self,
        mut event: ProtocolEvent,
        evidence: ExpandedEvidence,
        observe: impl FnOnce(&ProtocolEvent),
    ) -> Result<(), ProtocolError> {
        let edge_evidence = if evidence == ExpandedEvidence::OfSite {
            EdgeEvidence::SharedWithSite
        } else {
            EdgeEvidence::Required
        };
        normalize_conditions(&mut event);
        self.validate_common(&event)?;

        match self.state {
            StreamState::AwaitingStart if !matches!(&event, ProtocolEvent::ScanStarted(_)) => {
                return Err(ProtocolError::MissingScanStarted {
                    found: event.event_name(),
                });
            }
            StreamState::Completed => {
                return Err(ProtocolError::EventAfterScanCompleted {
                    found: event.event_name(),
                });
            }
            _ => {}
        }
        if self.payload_closed && is_payload_event(&event) {
            return Err(ProtocolError::PayloadAfterProfileCompletion {
                found: event.event_name(),
            });
        }

        match &event {
            ProtocolEvent::ScanStarted(started) => {
                if self.state != StreamState::AwaitingStart {
                    return Err(ProtocolError::DuplicateScanStarted);
                }
                require_non_empty("scan_started.root", &started.root)?;
                if self.policy == ValidationPolicy::SafeScan
                    && (!started.safe_mode || started.project_code_executed)
                {
                    return Err(ProtocolError::UnsafeScanMode {
                        safe_mode: started.safe_mode,
                        project_code_executed: started.project_code_executed,
                    });
                }
                if started.safe_mode && started.project_code_executed {
                    return Err(ProtocolError::Invariant(
                        "safe-mode scan reports project_code_executed=true".into(),
                    ));
                }
                let root = PathBuf::from(&started.root);
                self.canonical_root = root.canonicalize().ok();
                self.root = Some(root);
                self.validated_paths.clear();
                self.safe_mode = started.safe_mode;
                self.project_code_executed = started.project_code_executed;
                self.state = StreamState::Scanning;
            }
            ProtocolEvent::ProfileDeclared(declared) => {
                validate_profile(&declared.profile)?;
                if self.completed_profiles.contains(&declared.profile.id) {
                    return Err(ProtocolError::ProfileAlreadyCompleted {
                        profile_id: declared.profile.id.clone(),
                        event: event.event_name(),
                    });
                }
                insert_upsert(
                    &mut self.profiles,
                    declared.profile.id.clone(),
                    declared.profile.clone(),
                    "profile",
                )?;
            }
            ProtocolEvent::NodeUpsert(upsert) => {
                validate_node(&upsert.node)?;
                check_upsert_conflict(&self.nodes, &upsert.node.id, &upsert.node, "node")?;
            }
            ProtocolEvent::EdgeUpsert(upsert) => {
                let edge = &upsert.edge;
                let evidence = self.evidence_of_edge(edge, edge_evidence);
                validate_edge_with_evidence(edge, evidence)?;
                self.require_active_profile(&edge.profile_id, event.event_name())?;
                // The paths of a site were validated with the site.
                self.validate_evidence_paths(&edge.evidence)?;
                self.check_edge_conflict(edge)?;
            }
            ProtocolEvent::DependencySite(site) => {
                validate_site(&site.site)?;
                self.require_active_profile(&site.site.profile_id, event.event_name())?;
                self.validate_evidence_paths(&site.site.evidence)?;
                check_upsert_conflict(&self.sites, &site.site.id, &site.site, "dependency_site")?;
            }
            ProtocolEvent::Diagnostic(diagnostic) => {
                validate_diagnostic(&diagnostic.diagnostic)?;
                if let Some(profile_id) = &diagnostic.diagnostic.profile_id
                    && !self.profiles.contains_key(profile_id)
                {
                    return Err(ProtocolError::UndeclaredProfile {
                        profile_id: profile_id.clone(),
                        event: event.event_name(),
                    });
                }
                if let Some(path) = &diagnostic.diagnostic.path {
                    self.validate_path(path)?;
                }
                self.validate_evidence_paths(&diagnostic.diagnostic.evidence)?;
                check_upsert_conflict(
                    &self.diagnostics,
                    &diagnostic.diagnostic.id,
                    &diagnostic.diagnostic,
                    "diagnostic",
                )?;
            }
            ProtocolEvent::FileCompleted(completed) => {
                require_non_empty("file_completed.path", &completed.path)?;
                self.validate_path(&completed.path)?;
                let accounted = completed
                    .emitted_sites
                    .checked_add(completed.skipped_sites)
                    .ok_or_else(|| {
                        ProtocolError::Invariant(format!(
                            "file {} site ledger overflowed",
                            completed.path
                        ))
                    })?;
                if accounted != completed.discovered_sites {
                    return Err(ProtocolError::Invariant(format!(
                        "file {} discovered {} sites but emitted {} and skipped {}",
                        completed.path,
                        completed.discovered_sites,
                        completed.emitted_sites,
                        completed.skipped_sites
                    )));
                }
                if completed.skipped_sites > 0 && !completed.skipped {
                    return Err(ProtocolError::Invariant(format!(
                        "file {} reports skipped sites but skipped=false",
                        completed.path
                    )));
                }
                if completed.skipped && completed.reason.is_none() {
                    return Err(ProtocolError::Invariant(format!(
                        "skipped file {} has no reason",
                        completed.path
                    )));
                }
                if let Some(reason) = &completed.reason {
                    require_non_empty("file_completed.reason", reason)?;
                }
            }
            ProtocolEvent::ProfileCompleted(completed) => {
                self.require_declared_profile(&completed.profile_id, event.event_name())?;
                if !self.completed_profiles.insert(completed.profile_id.clone()) {
                    return Err(ProtocolError::DuplicateProfileCompletion {
                        profile_id: completed.profile_id.clone(),
                    });
                }
                if self.safe_mode && completed.coverage.project_code_executed {
                    return Err(ProtocolError::Invariant(format!(
                        "safe-mode profile {} reports project_code_executed=true",
                        completed.profile_id
                    )));
                }
                validate_coverage(&completed.coverage)?;
                validate_profile_coverage(&completed.profile_id, &completed.coverage, &self.sites)?;
                let profile = self
                    .profiles
                    .get(&completed.profile_id)
                    .expect("profile completion requires a declared profile");
                validate_profile_completeness(profile, &completed.coverage)?;
                if profile.language == "rust"
                    && completed
                        .coverage
                        .completeness
                        .contains(&CompletenessLevel::SemanticComplete)
                    && let Some(site) =
                        unrefined_rust_source_fallback_site(&self.sites, &completed.profile_id)
                {
                    return Err(ProtocolError::Invariant(format!(
                        "Rust semantic-complete profile {} cannot retain source fallback dependency site {}",
                        completed.profile_id, site.id
                    )));
                }
                self.profile_coverage
                    .insert(completed.profile_id.clone(), completed.coverage.clone());
                self.payload_closed = true;
            }
            ProtocolEvent::ScanCompleted(completed) => {
                let uncompleted: Vec<_> = self
                    .profiles
                    .keys()
                    .filter(|id| !self.completed_profiles.contains(*id))
                    .cloned()
                    .collect();
                if !uncompleted.is_empty() {
                    return Err(ProtocolError::UncompletedProfiles {
                        profile_ids: uncompleted,
                    });
                }
                if self.safe_mode && completed.coverage.project_code_executed {
                    return Err(ProtocolError::Invariant(
                        "safe-mode coverage reports project_code_executed=true".into(),
                    ));
                }
                validate_coverage(&completed.coverage)?;
                validate_scan_coverage(
                    &completed.coverage,
                    &self.profiles,
                    &self.sites,
                    &self.events,
                )?;
                validate_aggregate_profile_coverage(&completed.coverage, &self.profile_coverage)?;
                if completed.coverage.project_code_executed != self.project_code_executed {
                    return Err(ProtocolError::Invariant(format!(
                        "scan_started project_code_executed={} but final coverage reports {}",
                        self.project_code_executed, completed.coverage.project_code_executed
                    )));
                }
                validate_site_edge_maps(
                    &self.nodes,
                    &self.edges,
                    &self.sites,
                    EdgeEvidence::SharedWithSite,
                    EntityValidation::Prevalidated,
                )?;
                if claims_cross_language(&self.profiles, &self.nodes, &self.sites, &self.edges) {
                    self.restore_edge_evidence();
                    validate_cross_language_maps(
                        &self.profiles,
                        &self.nodes,
                        &self.edges,
                        &self.sites,
                    )?;
                }
                self.state = StreamState::Completed;
            }
        }

        observe(&event);
        if self.retain_graph_events {
            match &event {
                ProtocolEvent::NodeUpsert(upsert) if !self.nodes.contains_key(&upsert.node.id) => {
                    self.nodes
                        .insert(upsert.node.id.clone(), upsert.node.clone());
                }
                ProtocolEvent::EdgeUpsert(upsert) if !self.edges.contains_key(&upsert.edge.id) => {
                    self.edges
                        .insert(upsert.edge.id.clone(), upsert.edge.clone());
                }
                ProtocolEvent::DependencySite(site) if !self.sites.contains_key(&site.site.id) => {
                    self.sites.insert(site.site.id.clone(), site.site.clone());
                }
                ProtocolEvent::Diagnostic(diagnostic)
                    if !self.diagnostics.contains_key(&diagnostic.diagnostic.id) =>
                {
                    self.diagnostics.insert(
                        diagnostic.diagnostic.id.clone(),
                        diagnostic.diagnostic.clone(),
                    );
                }
                _ => {}
            }
            self.events.push(event);
        } else {
            match event {
                ProtocolEvent::NodeUpsert(upsert) => {
                    if !self.nodes.contains_key(&upsert.node.id) {
                        self.nodes.insert(upsert.node.id.clone(), upsert.node);
                    }
                }
                ProtocolEvent::EdgeUpsert(upsert) => {
                    if !self.edges.contains_key(&upsert.edge.id) {
                        self.edges.insert(upsert.edge.id.clone(), upsert.edge);
                    }
                }
                ProtocolEvent::DependencySite(site) => {
                    if !self.sites.contains_key(&site.site.id) {
                        self.sites.insert(site.site.id.clone(), site.site);
                    }
                }
                ProtocolEvent::Diagnostic(diagnostic) => {
                    if !self.diagnostics.contains_key(&diagnostic.diagnostic.id) {
                        self.diagnostics
                            .insert(diagnostic.diagnostic.id.clone(), diagnostic.diagnostic);
                    }
                }
                non_graph => {
                    self.events.push(non_graph);
                }
            }
        }
        Ok(())
    }

    fn evidence_of_edge<'a>(
        &'a self,
        edge: &'a GraphEdge,
        edge_evidence: EdgeEvidence,
    ) -> &'a [Evidence] {
        let site = edge.site_id.as_ref().and_then(|id| self.sites.get(id));
        effective_edge_evidence(edge, site, edge_evidence)
    }

    /// Refuses an edge that differs from an earlier one with its ID.
    fn check_edge_conflict(&self, edge: &GraphEdge) -> Result<(), ProtocolError> {
        let conflict = check_upsert_conflict(&self.edges, &edge.id, edge, "edge");
        let Some(existing) = self.edges.get(&edge.id).filter(|_| conflict.is_err()) else {
            return conflict;
        };
        // One of them may stand for the evidence that the other has.
        let whole = |edge: &GraphEdge| GraphEdge {
            evidence: self
                .evidence_of_edge(edge, EdgeEvidence::SharedWithSite)
                .to_vec(),
            ..edge.clone()
        };
        if whole(existing) == whole(edge) {
            return Ok(());
        }
        conflict
    }

    /// Gives every recorded edge its own copy of the evidence of its site.
    fn restore_edge_evidence(&mut self) {
        for edge in self
            .edges
            .values_mut()
            .filter(|edge| edge.evidence.is_empty())
        {
            if let Some(site) = edge.site_id.as_ref().and_then(|id| self.sites.get(id)) {
                edge.evidence.clone_from(&site.evidence);
            }
        }
    }

    /// Finishes validation and returns the canonicalized protocol contents.
    ///
    /// An edge that stands for the evidence of its site has none, unless the
    /// stream claims a cross-language contract.
    pub fn finish(self) -> Result<ValidatedProtocol, ProtocolError> {
        if self.state != StreamState::Completed {
            return Err(ProtocolError::IncompleteStream);
        }
        Ok(ValidatedProtocol {
            events: self.events,
            profiles: self.profiles,
            nodes: self.nodes,
            edges: self.edges,
            sites: self.sites,
            diagnostics: self.diagnostics,
        })
    }

    fn validate_common(&mut self, event: &ProtocolEvent) -> Result<(), ProtocolError> {
        let common = event.common();
        if common.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                found: common.protocol_version.clone(),
            });
        }
        require_non_empty("scan_id", &common.scan_id)?;
        require_non_empty("adapter", &common.adapter)?;
        require_non_empty("adapter_version", &common.adapter_version)?;
        if let Some(previous) = self.last_seq
            && common.seq <= previous
        {
            return Err(ProtocolError::NonMonotonicSequence {
                previous,
                found: common.seq,
            });
        }
        if let Some(identity) = &self.identity {
            check_identity("scan_id", &identity.scan_id, &common.scan_id)?;
            check_identity("adapter", &identity.adapter, &common.adapter)?;
            check_identity(
                "adapter_version",
                &identity.adapter_version,
                &common.adapter_version,
            )?;
        } else {
            self.identity = Some(StreamIdentity {
                scan_id: common.scan_id.clone(),
                adapter: common.adapter.clone(),
                adapter_version: common.adapter_version.clone(),
            });
        }
        self.last_seq = Some(common.seq);
        Ok(())
    }

    fn require_active_profile(
        &self,
        profile_id: &str,
        event: &'static str,
    ) -> Result<(), ProtocolError> {
        self.require_declared_profile(profile_id, event)?;
        if self.completed_profiles.contains(profile_id) {
            return Err(ProtocolError::ProfileAlreadyCompleted {
                profile_id: profile_id.into(),
                event,
            });
        }
        Ok(())
    }

    fn require_declared_profile(
        &self,
        profile_id: &str,
        event: &'static str,
    ) -> Result<(), ProtocolError> {
        if !self.profiles.contains_key(profile_id) {
            return Err(ProtocolError::UndeclaredProfile {
                profile_id: profile_id.into(),
                event,
            });
        }
        Ok(())
    }

    fn validate_evidence_paths(&mut self, evidence: &[Evidence]) -> Result<(), ProtocolError> {
        for item in evidence {
            if let Some(path) = &item.path {
                self.validate_path(path)?;
            }
        }
        Ok(())
    }

    fn validate_path(&mut self, path: &str) -> Result<(), ProtocolError> {
        if self.validated_paths.contains(path) {
            return Ok(());
        }
        let root = self
            .root
            .as_deref()
            .expect("scan_started always establishes a root before payload events");
        let candidate = Path::new(path);
        let lexically_escapes = candidate
            .components()
            .any(|component| matches!(component, Component::ParentDir))
            || (candidate.is_absolute() && !candidate.starts_with(root));
        if lexically_escapes {
            return Err(ProtocolError::UnsafePath {
                path: path.into(),
                root: root.display().to_string(),
            });
        }

        // Lexical checks cannot see a symlink under the repository that points
        // outside it. When both paths exist, canonicalize them and enforce the
        // same confinement rule on their resolved locations.
        if let Some(canonical_root) = self.canonical_root.as_deref() {
            let absolute_candidate = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                root.join(candidate)
            };
            if let Some(canonical_candidate) = canonical_existing_ancestor(&absolute_candidate)
                && !canonical_candidate.starts_with(canonical_root)
            {
                return Err(ProtocolError::UnsafePath {
                    path: path.into(),
                    root: canonical_root.display().to_string(),
                });
            }
        }
        self.validated_paths.insert(path.to_owned());
        Ok(())
    }
}

fn canonical_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut candidate = path.to_path_buf();
    loop {
        if let Ok(canonical) = candidate.canonicalize() {
            return Some(canonical);
        }
        if !candidate.pop() {
            return None;
        }
    }
}

/// Fully validated, canonicalized worker output.
#[derive(Clone, Debug)]
pub struct ValidatedProtocol {
    pub events: Vec<ProtocolEvent>,
    pub profiles: BTreeMap<String, Profile>,
    pub nodes: BTreeMap<String, GraphNode>,
    pub edges: BTreeMap<String, GraphEdge>,
    pub sites: BTreeMap<String, DependencySite>,
    pub diagnostics: BTreeMap<String, Diagnostic>,
}

/// Reads, size-limits, deserializes, and validates one NDJSON stream.
pub fn validate_ndjson(reader: impl BufRead) -> Result<ValidatedProtocol, ProtocolError> {
    validate_ndjson_with(reader, ProtocolValidator::new())
}

/// Validates an NDJSON stream and additionally requires safe static-scan mode.
pub fn validate_safe_ndjson(reader: impl BufRead) -> Result<ValidatedProtocol, ProtocolError> {
    validate_ndjson_with(reader, ProtocolValidator::for_safe_scan())
}

/// Validates a protocol-v1 stream and then applies the opt-in Milestone 2
/// semantic graph contract for symbol/type nodes and semantic dependencies.
///
/// The base protocol intentionally keeps node and edge kinds as an open
/// vocabulary. Producers that emit the shared semantic graph vocabulary can
/// call this stricter validator without narrowing protocol-v1 compatibility
/// for other producers.
pub fn validate_semantic_ndjson(reader: impl BufRead) -> Result<ValidatedProtocol, ProtocolError> {
    let protocol = validate_ndjson(reader)?;
    validate_semantic_maps(
        &protocol.profiles,
        &protocol.nodes,
        &protocol.edges,
        &protocol.sites,
        EdgeEvidence::Required,
        None,
    )?;
    Ok(protocol)
}

/// Applies both safe static-scan validation and the opt-in Milestone 2
/// semantic graph contract.
pub fn validate_safe_semantic_ndjson(
    reader: impl BufRead,
) -> Result<ValidatedProtocol, ProtocolError> {
    let protocol = validate_safe_ndjson(reader)?;
    validate_semantic_maps(
        &protocol.profiles,
        &protocol.nodes,
        &protocol.edges,
        &protocol.sites,
        EdgeEvidence::Required,
        None,
    )?;
    Ok(protocol)
}

/// Validates a supervised build-observer stream. Build streams are deliberately
/// stricter than compatible protocol-v1 streams: they must declare project-code
/// execution, contain only observed build dependency payload, and complete every
/// declared profile with `build-observed` coverage.
pub fn validate_build_ndjson(reader: impl BufRead) -> Result<ValidatedProtocol, ProtocolError> {
    let protocol = validate_ndjson(reader)?;
    validate_build_contract(&protocol)?;
    Ok(protocol)
}

/// Validates the build-observation contract on an already validated stream.
pub fn validate_build_contract(protocol: &ValidatedProtocol) -> Result<(), ProtocolError> {
    let started = protocol.events.first().and_then(|event| match event {
        ProtocolEvent::ScanStarted(started) => Some(started),
        _ => None,
    });
    if started.is_none_or(|started| started.safe_mode || !started.project_code_executed) {
        return invariant(
            "build observation must declare safe_mode=false and project_code_executed=true".into(),
        );
    }

    if protocol.sites.values().any(|site| {
        site.evidence
            .first()
            .is_none_or(|evidence| evidence.kind != EvidenceKind::Build)
    }) {
        return invariant("build observation contains a non-build dependency site".into());
    }
    if protocol
        .edges
        .values()
        .any(|edge| edge.phase != Phase::Build)
    {
        return invariant("build observation contains a non-build edge".into());
    }
    if protocol.profiles.is_empty() {
        return invariant("build observation must declare at least one profile".into());
    }
    for profile in protocol.profiles.values() {
        reject_secret_like_properties(
            &format!("build profile {} properties", profile.id),
            &profile.properties,
        )?;
        reject_secret_like_properties(
            &format!("build profile {} environment", profile.id),
            &profile.environment,
        )?;
    }
    for node in protocol.nodes.values() {
        reject_secret_like_properties(&format!("build node {}", node.id), &node.properties)?;
    }
    for diagnostic in protocol.diagnostics.values() {
        reject_secret_like_properties(
            &format!("build diagnostic {}", diagnostic.id),
            &diagnostic.properties,
        )?;
        for evidence in &diagnostic.evidence {
            reject_secret_like_properties(
                &format!("build diagnostic {} evidence", diagnostic.id),
                &evidence.properties,
            )?;
        }
    }

    let profile_coverage = protocol.events.iter().filter_map(|event| match event {
        ProtocolEvent::ProfileCompleted(completed) => {
            Some((completed.profile_id.as_str(), &completed.coverage))
        }
        _ => None,
    });
    for (profile_id, coverage) in profile_coverage {
        if !coverage.project_code_executed
            || !coverage
                .completeness
                .contains(&CompletenessLevel::BuildObserved)
        {
            return invariant(format!(
                "build profile {profile_id} must report project_code_executed=true and build-observed"
            ));
        }
    }
    let completed = protocol.events.last().and_then(|event| match event {
        ProtocolEvent::ScanCompleted(completed) => Some(completed),
        _ => None,
    });
    if completed.is_none_or(|completed| {
        !completed.coverage.project_code_executed
            || !completed
                .coverage
                .completeness
                .contains(&CompletenessLevel::BuildObserved)
    }) {
        return invariant(
            "build observation must complete with project_code_executed=true and build-observed"
                .into(),
        );
    }

    let mut provenance: Option<BuildProvenance<'_>> = None;
    for site in protocol.sites.values() {
        let current = build_provenance(
            &format!("build dependency site {}", site.id),
            &site.profile_id,
            &site.evidence,
        )?;
        if let Some(expected) = provenance
            && !expected.same_attempt(current)
        {
            return invariant("build observation mixes attempt provenance".into());
        }
        provenance = Some(current);
    }
    for edge in protocol.edges.values() {
        let current = build_provenance(
            &format!("build edge {}", edge.id),
            &edge.profile_id,
            &edge.evidence,
        )?;
        if let Some(expected) = provenance
            && !expected.same_attempt(current)
        {
            return invariant("build observation mixes attempt provenance".into());
        }
        provenance = Some(current);
    }
    Ok(())
}

/// Validates the opt-in Milestone 2 semantic graph contract on an already
/// validated protocol stream.
pub fn validate_semantic_contract(protocol: &ValidatedProtocol) -> Result<(), ProtocolError> {
    let index = validate_site_edge_maps(
        &protocol.nodes,
        &protocol.edges,
        &protocol.sites,
        EdgeEvidence::Required,
        EntityValidation::Full,
    )?;
    validate_semantic_maps(
        &protocol.profiles,
        &protocol.nodes,
        &protocol.edges,
        &protocol.sites,
        EdgeEvidence::Required,
        Some(&index),
    )?;
    validate_cross_language_maps(
        &protocol.profiles,
        &protocol.nodes,
        &protocol.edges,
        &protocol.sites,
    )
}

fn validate_ndjson_with(
    mut reader: impl BufRead,
    mut validator: ProtocolValidator,
) -> Result<ValidatedProtocol, ProtocolError> {
    let mut line = Vec::new();
    let mut line_number = 0_usize;
    loop {
        line.clear();
        let bytes_read =
            reader
                .read_until(b'\n', &mut line)
                .map_err(|source| ProtocolError::Io {
                    line: line_number + 1,
                    source,
                })?;
        if bytes_read == 0 {
            break;
        }
        line_number += 1;
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.len() > MAX_EVENT_LINE_BYTES {
            return Err(ProtocolError::LineTooLong {
                line: line_number,
                limit: MAX_EVENT_LINE_BYTES,
            });
        }
        let event = serde_json::from_slice(&line).map_err(|source| ProtocolError::Json {
            line: line_number,
            source,
        })?;
        validator.push(event)?;
    }
    validator.finish()
}

/// Validates the authoritative dependency-site classifications against their
/// graph nodes and edges.
pub fn validate_site_edge_invariants(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    sites: &[DependencySite],
) -> Result<(), ProtocolError> {
    let nodes = nodes
        .iter()
        .cloned()
        .map(|node| (node.id.clone(), node))
        .collect();
    let edges = edges
        .iter()
        .cloned()
        .map(|edge| (edge.id.clone(), edge))
        .collect();
    let sites = sites
        .iter()
        .cloned()
        .map(|site| (site.id.clone(), site))
        .collect();
    validate_site_edge_maps(
        &nodes,
        &edges,
        &sites,
        EdgeEvidence::Required,
        EntityValidation::Full,
    )?;
    Ok(())
}

/// Validates an in-memory graph against both the base endpoint/site contract
/// and the opt-in semantic symbol/type/dependency contract.
///
/// Workers use this before atomically merging a semantic delta with an
/// existing syntax graph, avoiding a serialize/parse round trip solely for
/// contract validation.
pub fn validate_semantic_graph(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    sites: &[DependencySite],
) -> Result<(), ProtocolError> {
    let nodes: BTreeMap<_, _> = nodes
        .iter()
        .cloned()
        .map(|node| (node.id.clone(), node))
        .collect();
    let edges: BTreeMap<_, _> = edges
        .iter()
        .cloned()
        .map(|edge| (edge.id.clone(), edge))
        .collect();
    let sites: BTreeMap<_, _> = sites
        .iter()
        .cloned()
        .map(|site| (site.id.clone(), site))
        .collect();
    validate_semantic_graph_maps(&nodes, &edges, &sites)
}

/// Validates an in-memory graph that is already indexed by stable ID.
///
/// Large semantic producers use this form to retain the same validation
/// boundary without cloning every graph payload into a second index.
pub fn validate_semantic_graph_maps(
    nodes: &BTreeMap<String, GraphNode>,
    edges: &BTreeMap<String, GraphEdge>,
    sites: &BTreeMap<String, DependencySite>,
) -> Result<(), ProtocolError> {
    validate_graph_maps(nodes, edges, sites, EdgeEvidence::Required)
}

/// Validates an in-memory producer graph whose site-linked edges may leave
/// `evidence` empty to share the evidence of their dependency site.
///
/// This is an in-memory representation only: a producer that uses it must
/// copy the site evidence back into each such edge before it emits the edge,
/// and the wire protocol still requires every edge to carry its own evidence
/// (`validate_semantic_graph_maps`). On a large Rust workspace the edge copies
/// of site evidence took about a quarter of the worker heap (#578).
pub fn validate_semantic_graph_maps_with_shared_site_evidence(
    nodes: &BTreeMap<String, GraphNode>,
    edges: &BTreeMap<String, GraphEdge>,
    sites: &BTreeMap<String, DependencySite>,
) -> Result<(), ProtocolError> {
    validate_graph_maps(nodes, edges, sites, EdgeEvidence::SharedWithSite)
}

fn validate_graph_maps(
    nodes: &BTreeMap<String, GraphNode>,
    edges: &BTreeMap<String, GraphEdge>,
    sites: &BTreeMap<String, DependencySite>,
    edge_evidence: EdgeEvidence,
) -> Result<(), ProtocolError> {
    let index =
        validate_site_edge_maps(nodes, edges, sites, edge_evidence, EntityValidation::Full)?;
    let profiles = BTreeMap::new();
    validate_semantic_maps(&profiles, nodes, edges, sites, edge_evidence, Some(&index))
}

/// Whether a site-linked edge with empty `evidence` shares its site's
/// evidence (in-memory producer graphs only) or is invalid (the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeEvidence {
    Required,
    SharedWithSite,
}

/// Whether per-entity checks (`validate_node`/`validate_edge`/`validate_site`)
/// still need to run over the map values or were already enforced incrementally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntityValidation {
    Full,
    Prevalidated,
}

#[derive(Clone, Copy)]
struct Owner<'a> {
    prefix: &'a str,
    id: &'a str,
}

impl fmt::Display for Owner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.prefix)?;
        f.write_str(" ")?;
        f.write_str(self.id)
    }
}

#[derive(Clone, Copy)]
struct SuffixedOwner<T> {
    owner: T,
    suffix: &'static str,
}

impl<T: fmt::Display> fmt::Display for SuffixedOwner<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.owner, self.suffix)
    }
}

/// The 1-based source range that a semantic ID is made of.
#[derive(Clone, Copy, Debug)]
pub struct SourceSpan {
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

impl SourceSpan {
    /// The range of `evidence`, if all of it is known.
    #[must_use]
    pub fn of_evidence(evidence: &Evidence) -> Option<Self> {
        Some(Self {
            start_line: evidence.start_line?,
            start_column: evidence.start_column?,
            end_line: evidence.end_line?,
            end_column: evidence.end_column?,
        })
    }
}

/// Returns the effective evidence slice for `edge` without cloning `GraphEdge`
/// or `Vec<Evidence>`: a shared-evidence edge borrows its linked site's
/// evidence when its own evidence list is empty.
fn effective_edge_evidence<'a>(
    edge: &'a GraphEdge,
    site: Option<&'a DependencySite>,
    edge_evidence: EdgeEvidence,
) -> &'a [Evidence] {
    match site {
        Some(site) if edge_evidence == EdgeEvidence::SharedWithSite && edge.evidence.is_empty() => {
            &site.evidence
        }
        _ => &edge.evidence,
    }
}

fn validate_site_target_node(
    site: &DependencySite,
    target: &str,
    nodes: &HashMap<&str, &GraphNode>,
) -> Result<(), ProtocolError> {
    let node = nodes.get(target).ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "dependency site {} references missing target node {}",
            site.id, target
        ))
    })?;
    match site.resolution_status {
        ResolutionStatus::Resolved
            if matches!(node.kind.as_str(), "external_system" | "unknown_target") =>
        {
            return invariant(format!(
                "resolved dependency site {} targets non-concrete node {} of kind {}",
                site.id, node.id, node.kind
            ));
        }
        ResolutionStatus::External if node.kind != "external_system" => {
            return invariant(format!(
                "external dependency site {} targets node {} of kind {}",
                site.id, node.id, node.kind
            ));
        }
        ResolutionStatus::Unresolved if node.kind != "unknown_target" => {
            return invariant(format!(
                "unresolved dependency site {} targets node {} of kind {}",
                site.id, node.id, node.kind
            ));
        }
        _ => {}
    }
    Ok(())
}

type NodesById<'a> = HashMap<&'a str, &'a GraphNode>;

/// The objects of a graph in ID order, with the links that its checks follow.
///
/// The IDs share long prefixes, which makes comparing them along a tree path
/// slow. So each link is looked up once, by hash.
#[derive(Debug)]
struct GraphIndex<'a> {
    nodes: NodesById<'a>,
    node_list: Vec<&'a GraphNode>,
    edges: Vec<&'a GraphEdge>,
    sites: Vec<&'a DependencySite>,
    /// The position of each edge's site, unless the edge has no known site.
    edge_sites: Vec<Option<usize>>,
    /// The edges that have a known site, by the position of the site.
    site_edges: Vec<&'a GraphEdge>,
    /// Where the edges of each site are in `site_edges`.
    site_edge_ranges: Vec<Range<usize>>,
}

/// The links between `edges` and `sites`: the position of the site of each edge,
/// unless the edge has no known site, the edges by site, and where the edges of
/// each site are among those.
fn link_sites<'a>(
    edges: &[&'a GraphEdge],
    sites: &BTreeMap<String, DependencySite>,
) -> (Vec<Option<usize>>, Vec<&'a GraphEdge>, Vec<Range<usize>>) {
    let positions = sites
        .keys()
        .enumerate()
        .map(|(position, id)| (id.as_str(), position))
        .collect::<HashMap<_, _>>();
    let edge_sites = map_all(
        edges,
        || (),
        |(), edge| positions.get(edge.site_id.as_deref()?).copied(),
    );
    let (site_edges, ends) = edges_by_site(edges, &edge_sites, sites.len());
    let range_at = |position: usize| {
        let start = position.checked_sub(1).map_or(0, |previous| ends[previous]);
        start..ends[position]
    };
    let ranges = sites.iter().enumerate().map(|(position, (key, site))| {
        // The caller may have indexed a site by another ID than its own. The
        // edges that name its own ID are the ones that belong to it.
        if *key == site.id {
            range_at(position)
        } else {
            let own = positions.get(site.id.as_str());
            own.map_or(0..0, |&position| range_at(position))
        }
    });
    let ranges = ranges.collect();
    (edge_sites, site_edges, ranges)
}

/// The edges by the position of their site, and where those of each site end. A
/// stable counting sort.
fn edges_by_site<'a>(
    edges: &[&'a GraphEdge],
    edge_sites: &[Option<usize>],
    site_count: usize,
) -> (Vec<&'a GraphEdge>, Vec<usize>) {
    let mut next = vec![0; site_count];
    for site in edge_sites.iter().flatten() {
        next[*site] += 1;
    }
    let mut start = 0;
    for count in &mut next {
        start += std::mem::replace(count, start);
    }
    let mut by_site = Vec::new();
    if let Some(&any_edge) = edges.first() {
        by_site.resize(start, any_edge);
    }
    for (edge, site) in edges.iter().zip(edge_sites) {
        if let Some(site) = *site {
            by_site[next[site]] = edge;
            next[site] += 1;
        }
    }
    // Past the last edge of a site is where its edges end.
    (by_site, next)
}

impl<'a> GraphIndex<'a> {
    fn new(
        nodes: &'a BTreeMap<String, GraphNode>,
        edges: &'a BTreeMap<String, GraphEdge>,
        sites: &'a BTreeMap<String, DependencySite>,
    ) -> Self {
        let index_nodes = || {
            let by_id = nodes.iter().map(|(id, node)| (id.as_str(), node));
            (by_id.collect(), nodes.values().collect())
        };
        let index_links = || {
            let edges = edges.values().collect::<Vec<_>>();
            let links = link_sites(&edges, sites);
            (edges, links)
        };
        let ((nodes, node_list), (edges, (edge_sites, site_edges, site_edge_ranges))) =
            both(nodes.len().min(edges.len()), index_nodes, index_links);
        Self {
            nodes,
            node_list,
            edges,
            sites: sites.values().collect(),
            edge_sites,
            site_edges,
            site_edge_ranges,
        }
    }

    fn site_of_edge(&self, edge: usize) -> Option<&'a DependencySite> {
        self.edge_sites[edge].map(|site| self.sites[site])
    }

    fn edges_of_site(&self, site: usize) -> &[&'a GraphEdge] {
        &self.site_edges[self.site_edge_ranges[site].clone()]
    }

    /// The edges of the site with this ID, if the graph has that site.
    #[cfg(test)]
    fn get(&self, site_id: &str) -> Option<&[&'a GraphEdge]> {
        let site = self.sites.iter().position(|site| site.id == site_id)?;
        Some(self.edges_of_site(site))
    }
}

fn validate_site_edge_maps<'a>(
    nodes: &'a BTreeMap<String, GraphNode>,
    edges: &'a BTreeMap<String, GraphEdge>,
    sites: &'a BTreeMap<String, DependencySite>,
    edge_evidence: EdgeEvidence,
    entity_validation: EntityValidation,
) -> Result<GraphIndex<'a>, ProtocolError> {
    let index = GraphIndex::new(nodes, edges, sites);
    let nodes = &index.nodes;
    let check_edge = |(): &mut (), position: usize, &edge: &&'a GraphEdge| {
        let linked_site = index.site_of_edge(position);
        if entity_validation == EntityValidation::Full {
            validate_edge_with_evidence(
                edge,
                effective_edge_evidence(edge, linked_site, edge_evidence),
            )?;
        }
        if !nodes.contains_key(edge.source.as_str()) {
            return invariant(format!(
                "edge {} references missing source node {}",
                edge.id, edge.source
            ));
        }
        if !nodes.contains_key(edge.target.as_str()) {
            return invariant(format!(
                "edge {} references missing target node {}",
                edge.id, edge.target
            ));
        }
        if let Some(site_id) = edge.site_id.as_deref()
            && linked_site.is_none()
        {
            return invariant(format!(
                "edge {} references missing dependency site {}",
                edge.id, site_id
            ));
        }
        Ok(())
    };
    check_all(&index.edges, || (), check_edge)?;

    let check_site = |(): &mut (), position: usize, &site: &&'a DependencySite| {
        if entity_validation == EntityValidation::Full {
            validate_site(site)?;
        }
        if !nodes.contains_key(site.source.as_str()) {
            return invariant(format!(
                "dependency site {} references missing source node {}",
                site.id, site.source
            ));
        }
        let multi_targets: Option<BTreeSet<&str>> = match site.target_ids.as_slice() {
            [] => match site.resolution_status {
                ResolutionStatus::Resolved
                | ResolutionStatus::External
                | ResolutionStatus::Unresolved => {
                    return invariant(format!(
                        "dependency site {} with status {:?} must have exactly one target",
                        site.id, site.resolution_status
                    ));
                }
                ResolutionStatus::Candidates => {
                    return invariant(format!(
                        "candidate dependency site {} must have at least one target",
                        site.id
                    ));
                }
            },
            [single] => {
                validate_site_target_node(site, single, nodes)?;
                None
            }
            many => {
                let targets: BTreeSet<&str> = many.iter().map(String::as_str).collect();
                if targets.len() != many.len() {
                    return invariant(format!(
                        "dependency site {} contains duplicate targets",
                        site.id
                    ));
                }
                if matches!(
                    site.resolution_status,
                    ResolutionStatus::Resolved
                        | ResolutionStatus::External
                        | ResolutionStatus::Unresolved
                ) {
                    return invariant(format!(
                        "dependency site {} with status {:?} must have exactly one target",
                        site.id, site.resolution_status
                    ));
                }
                for &target in &targets {
                    validate_site_target_node(site, target, nodes)?;
                }
                Some(targets)
            }
        };
        if site.resolution_status == ResolutionStatus::Unresolved && site.reason.is_none() {
            return invariant(format!(
                "unresolved dependency site {} has no reason",
                site.id
            ));
        }

        let target_count = multi_targets.as_ref().map_or(1, BTreeSet::len);
        let site_edges = index.edges_of_site(position);
        if site_edges.len() != target_count {
            return invariant(format!(
                "dependency site {} has {} targets but {} edges",
                site.id,
                target_count,
                site_edges.len()
            ));
        }
        let targets_match = match multi_targets {
            None => site_edges[0].target.as_str() == site.target_ids[0].as_str(),
            Some(targets) => {
                let edge_targets: BTreeSet<&str> =
                    site_edges.iter().map(|edge| edge.target.as_str()).collect();
                edge_targets == targets
            }
        };
        if !targets_match {
            return invariant(format!(
                "dependency site {} target set does not match its edge target set",
                site.id
            ));
        }
        for &edge in site_edges {
            let effective_evidence = effective_edge_evidence(edge, Some(site), edge_evidence);
            if edge.source != site.source {
                return invariant(format!(
                    "edge {} source does not match dependency site {}",
                    edge.id, site.id
                ));
            }
            if edge.profile_id != site.profile_id {
                return invariant(format!(
                    "edge {} profile does not match dependency site {}",
                    edge.id, site.id
                ));
            }
            if edge.resolution_status != site.resolution_status {
                return invariant(format!(
                    "edge {} status does not match dependency site {}",
                    edge.id, site.id
                ));
            }
            if edge.precision != site.precision {
                return invariant(format!(
                    "edge {} precision does not match dependency site {}",
                    edge.id, site.id
                ));
            }
            if site
                .evidence
                .first()
                .is_some_and(is_observed_build_evidence)
            {
                if edge.phase != Phase::Build {
                    return invariant(format!(
                        "build dependency site {} is linked to non-build edge {}",
                        site.id, edge.id
                    ));
                }
                let site_provenance = build_provenance(
                    Owner {
                        prefix: "build dependency site",
                        id: &site.id,
                    },
                    &site.profile_id,
                    &site.evidence,
                )?;
                let edge_provenance = build_provenance(
                    Owner {
                        prefix: "build edge",
                        id: &edge.id,
                    },
                    &edge.profile_id,
                    effective_evidence,
                )?;
                if !site_provenance.same_attempt(edge_provenance) {
                    return invariant(format!(
                        "build edge {} provenance does not match dependency site {}",
                        edge.id, site.id
                    ));
                }
                let expected_site_id = build_site_stable_id(site)?;
                if site.id != expected_site_id {
                    return invariant(format!(
                        "build dependency site {} does not match its stable identity; expected {}",
                        site.id, expected_site_id
                    ));
                }
                let expected_edge_id =
                    build_edge_stable_id_with_evidence(edge, effective_evidence)?;
                if edge.id != expected_edge_id {
                    return invariant(format!(
                        "build edge {} does not match its stable identity; expected {}",
                        edge.id, expected_edge_id
                    ));
                }
            }
            // A site condition describes when the syntax site participates at
            // all. Each concrete candidate edge may further narrow that site
            // (for example package exports' browser vs. server targets).
        }
        Ok(())
    };
    check_all(&index.sites, || (), check_site)?;
    if entity_validation == EntityValidation::Full {
        check_all(&index.node_list, || (), |(), _, node| validate_node(node))?;
    }
    Ok(index)
}

const SOURCE_BATCH_CONTRACT_VERSION: &str = "depgraph-analysis-unit-v2";

/// Returns the profile namespace used by stable semantic graph identities.
///
/// Source-batch workers keep a wire profile per chunk so the protocol can
/// attribute coverage and diagnostics to an execution. Graph identities must
/// remain stable across chunks, however, so v2 declarations carry the
/// chunk-independent logical profile ID. Validate the alias here, at the
/// protocol boundary, before using it for any identity check.
pub fn semantic_identity_profile_id(
    profile_id: &str,
    profiles: &BTreeMap<String, Profile>,
) -> Result<String, ProtocolError> {
    let Some(profile) = profiles.get(profile_id) else {
        return Ok(profile_id.to_owned());
    };
    let Some(contract) = profile
        .properties
        .get("analysis_unit_contract")
        .and_then(Value::as_str)
    else {
        return Ok(profile_id.to_owned());
    };
    if contract != SOURCE_BATCH_CONTRACT_VERSION {
        return Ok(profile_id.to_owned());
    }
    let property = |key: &str| {
        profile
            .properties
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    let base = property("analysis_base_profile_id").ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "source-batch profile {profile_id} omitted analysis_base_profile_id"
        ))
    })?;
    let unit = property("analysis_unit_id").ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "source-batch profile {profile_id} omitted analysis_unit_id"
        ))
    })?;
    let stage = property("analysis_stage").ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "source-batch profile {profile_id} omitted analysis_stage"
        ))
    })?;
    if !matches!(stage, "syntax" | "semantic") {
        return invariant(format!(
            "source-batch profile {profile_id} has unsupported analysis_stage {stage:?}"
        ));
    }
    let logical = property("analysis_logical_profile_id").ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "source-batch profile {profile_id} omitted analysis_logical_profile_id"
        ))
    })?;
    let expected = match profile.language.as_str() {
        "web" | "typescript" | "javascript" => stable_id_from_value(
            "profile",
            &json!({
                "base_profile": base,
                "contract_version": SOURCE_BATCH_CONTRACT_VERSION,
                "stage": stage,
                "unit_id": unit,
            }),
        ),
        "go" => stable_id_from_value(
            "profile",
            &json!({
                "kind": "profile",
                "workspace": "go-analysis-unit-v2-logical",
                "parts": [base, unit, stage],
            }),
        ),
        language => {
            return invariant(format!(
                "source-batch profile {profile_id} has unsupported language {language:?}"
            ));
        }
    };
    if logical != expected {
        return invariant(format!(
            "source-batch profile {profile_id} logical profile does not match its unit and stage; expected {expected}"
        ));
    }
    Ok(logical.to_owned())
}

fn resolve_logical_profile_id<'cache, 'key>(
    cache: &'cache mut HashMap<&'key str, String>,
    profile_id: &'key str,
    profiles: &BTreeMap<String, Profile>,
) -> Result<&'cache str, ProtocolError> {
    match cache.entry(profile_id) {
        Entry::Occupied(entry) => Ok(entry.into_mut().as_str()),
        Entry::Vacant(entry) => {
            let resolved = semantic_identity_profile_id(profile_id, profiles)?;
            Ok(entry.insert(resolved).as_str())
        }
    }
}

fn validate_semantic_maps<'a>(
    profiles: &BTreeMap<String, Profile>,
    nodes: &'a BTreeMap<String, GraphNode>,
    edges: &'a BTreeMap<String, GraphEdge>,
    sites: &'a BTreeMap<String, DependencySite>,
    edge_evidence: EdgeEvidence,
    prebuilt_index: Option<&GraphIndex<'a>>,
) -> Result<(), ProtocolError> {
    let built_index;
    let index = match prebuilt_index {
        Some(index) => index,
        None => {
            built_index = GraphIndex::new(nodes, edges, sites);
            &built_index
        }
    };
    let nodes = &index.nodes;
    let check_node = |(): &mut (), _: usize, &node: &&'a GraphNode| {
        validate_semantic_node(node)?;
        if node.kind == "symbol"
            && let Some(identity) = node.properties.get("canonical_identity")
        {
            for field in ["enclosing_symbol", "generated_from"] {
                if let Some(origin) = identity.get(field).and_then(Value::as_str) {
                    let origin_node = nodes.get(origin).ok_or_else(|| {
                        ProtocolError::Invariant(format!(
                            "symbol node {} canonical_identity.{field} references missing node {origin}",
                            node.id
                        ))
                    })?;
                    if field == "enclosing_symbol" && origin_node.kind != "symbol" {
                        return invariant(format!(
                            "symbol node {} canonical_identity.enclosing_symbol references non-symbol node {} of kind {}",
                            node.id, origin_node.id, origin_node.kind
                        ));
                    }
                }
            }
        }
        Ok(())
    };
    check_all(&index.node_list, || (), check_node)?;

    type LogicalProfileIds<'a> = HashMap<&'a str, String>;
    let check_edge = |logical_profile_ids: &mut LogicalProfileIds<'a>,
                      position: usize,
                      &edge: &&'a GraphEdge| {
        let linked_site = index.site_of_edge(position);
        let effective_evidence = effective_edge_evidence(edge, linked_site, edge_evidence);
        let linked_to_strict_site = linked_site.is_some_and(is_evidence_driven_semantic_site);
        if let Some(expected_kind) = linked_site.and_then(source_fallback_edge_kind_for_site) {
            validate_source_fallback_edge(
                linked_site.expect("source fallback edge has a linked site"),
                edge,
                effective_evidence,
                expected_kind,
            )?;
            return Ok(());
        }
        let logical_profile_id =
            resolve_logical_profile_id(logical_profile_ids, edge.profile_id.as_str(), profiles)?;
        validate_semantic_edge(
            edge,
            effective_evidence,
            linked_to_strict_site,
            logical_profile_id,
        )?;

        if is_semantic_definition_relation(edge, effective_evidence) {
            validate_definition_relation_endpoints(nodes, edge)?;
        }

        let Some(site) = linked_site else {
            return Ok(());
        };
        let expected_edge_kind = semantic_edge_kind_for_site(site, linked_to_strict_site);
        if expected_edge_kind.is_none() {
            if is_common_semantic_edge_kind(edge.kind.as_str())
                || is_framework_semantic_edge(edge, effective_evidence)
            {
                return invariant(format!(
                    "semantic edge {} of kind {} requires a compatible semantic dependency site, found {}",
                    edge.id, edge.kind, site.kind
                ));
            }
            return Ok(());
        }
        let expected_edge_kind = expected_edge_kind.expect("semantic site kind checked");
        if edge.kind != expected_edge_kind {
            return invariant(format!(
                "semantic dependency site {} of kind {} requires {expected_edge_kind} edges, found {}",
                site.id, site.kind, edge.kind
            ));
        }
        Ok(())
    };
    check_all(&index.edges, LogicalProfileIds::new, check_edge)?;

    // Which site comes first depends on their order, so this is not checked in
    // parallel.
    let mut code_link_sources = HashSet::new();
    let repeated_code_links = index
        .sites
        .iter()
        .enumerate()
        .filter(|(_, site)| {
            is_framework_code_link_kind(&site.kind)
                && !code_link_sources.insert((
                    site.kind.as_str(),
                    site.profile_id.as_str(),
                    site.source.as_str(),
                ))
        })
        .map(|(position, _)| position)
        .collect::<HashSet<_>>();
    let check_site = |logical_profile_ids: &mut LogicalProfileIds<'a>,
                      position: usize,
                      &site: &&'a DependencySite| {
        let strict_dependency_site = is_evidence_driven_semantic_site(site);
        let logical_profile_id =
            resolve_logical_profile_id(logical_profile_ids, site.profile_id.as_str(), profiles)?;
        validate_semantic_site(site, strict_dependency_site, logical_profile_id)?;
        if repeated_code_links.contains(&position) {
            return invariant(format!(
                "framework semantic source {} must have at most one {} site",
                site.source, site.kind
            ));
        }
        if source_fallback_edge_kind_for_site(site).is_some() {
            validate_source_fallback_site(nodes, site)?;
            return Ok(());
        }
        if semantic_edge_kind_for_site(site, strict_dependency_site).is_none() {
            return Ok(());
        }
        let source_node = nodes
            .get(site.source.as_str())
            .expect("base validation requires dependency-site sources to exist");
        let rust_semantic_site = is_rust_semantic_dependency_site(site, source_node);
        let web_semantic_site = is_web_semantic_dependency_site(site, source_node);
        let go_semantic_site = is_go_semantic_dependency_site(site, source_node);
        let framework_semantic_site = is_framework_semantic_site_kind(&site.kind);
        if framework_semantic_site {
            validate_framework_site_endpoints(nodes, site)?;
        }
        match site.kind.as_str() {
            "call" if source_node.kind != "symbol" => {
                return invariant(format!(
                    "semantic call site {} source {} must be a symbol node",
                    site.id, source_node.id
                ));
            }
            "value_reference" if source_node.kind != "symbol" => {
                return invariant(format!(
                    "semantic value-reference site {} source {} must be a symbol node",
                    site.id, source_node.id
                ));
            }
            "type_use"
                if !(matches!(source_node.kind.as_str(), "symbol" | "type")
                    || web_semantic_site && source_node.kind == "file") =>
            {
                return invariant(format!(
                    "semantic type-use site {} source {} must be a symbol/type node (or a Web file fallback)",
                    site.id, source_node.id
                ));
            }
            "rust_use" if !matches!(source_node.kind.as_str(), "module" | "symbol") => {
                return invariant(format!(
                    "Rust semantic use site {} source {} must be a module or symbol node",
                    site.id, source_node.id
                ));
            }
            "rust_reexport" if source_node.kind != "module" => {
                return invariant(format!(
                    "Rust semantic re-export site {} source {} must be a module node",
                    site.id, source_node.id
                ));
            }
            "web_import" | "web_reexport" if source_node.kind != "file" => {
                return invariant(format!(
                    "Web semantic {} site {} source {} must be a file node",
                    site.kind, site.id, source_node.id
                ));
            }
            _ => {}
        }
        if rust_semantic_site
            && source_node
                .properties
                .get("language")
                .and_then(Value::as_str)
                != Some("rust")
        {
            return invariant(format!(
                "Rust semantic dependency site {} source {} must declare language=rust",
                site.id, source_node.id
            ));
        }
        if web_semantic_site
            && !matches!(
                source_node
                    .properties
                    .get("language")
                    .and_then(Value::as_str),
                Some("typescript" | "javascript")
            )
        {
            return invariant(format!(
                "Web semantic dependency site {} source {} must declare language=typescript or javascript",
                site.id, source_node.id
            ));
        }
        if go_semantic_site
            && source_node
                .properties
                .get("language")
                .and_then(Value::as_str)
                != Some("go")
        {
            return invariant(format!(
                "Go semantic dependency site {} source {} must declare language=go",
                site.id, source_node.id
            ));
        }
        if go_semantic_site {
            for target_id in &site.target_ids {
                let target = nodes
                    .get(target_id.as_str())
                    .expect("base validation requires dependency-site targets to exist");
                if target.properties.get("language").and_then(Value::as_str) != Some("go") {
                    return invariant(format!(
                        "Go semantic dependency site {} target {} must declare language=go",
                        site.id, target.id
                    ));
                }
            }
        }

        if matches!(
            site.resolution_status,
            ResolutionStatus::Resolved | ResolutionStatus::Candidates
        ) {
            for target_id in &site.target_ids {
                let target = nodes
                    .get(target_id.as_str())
                    .expect("base validation requires dependency-site targets to exist");
                match site.kind.as_str() {
                    "call" if target.kind != "symbol" => {
                        return invariant(format!(
                            "semantic call site {} concrete target {} must be a symbol node",
                            site.id, target.id
                        ));
                    }
                    "type_use" if !valid_semantic_type_target(site, target, web_semantic_site) => {
                        return invariant(format!(
                            "semantic type-use site {} concrete target {} must be a type node",
                            site.id, target.id
                        ));
                    }
                    "value_reference" if target.kind != "symbol" => {
                        return invariant(format!(
                            "semantic value-reference site {} concrete target {} must be a symbol node",
                            site.id, target.id
                        ));
                    }
                    "rust_use" | "rust_reexport"
                        if !matches!(target.kind.as_str(), "module" | "symbol" | "type") =>
                    {
                        return invariant(format!(
                            "Rust semantic {} site {} concrete target {} must be a module, symbol, or type node",
                            site.kind, site.id, target.id
                        ));
                    }
                    "web_import" | "web_reexport"
                        if !matches!(target.kind.as_str(), "file" | "symbol" | "type") =>
                    {
                        return invariant(format!(
                            "Web semantic {} site {} concrete target {} must be a file, symbol, or type node",
                            site.kind, site.id, target.id
                        ));
                    }
                    _ => {}
                }
                if rust_semantic_site
                    && target.properties.get("language").and_then(Value::as_str) != Some("rust")
                {
                    return invariant(format!(
                        "Rust semantic dependency site {} concrete target {} must declare language=rust",
                        site.id, target.id
                    ));
                }
                if web_semantic_site
                    && !matches!(
                        target.properties.get("language").and_then(Value::as_str),
                        Some("typescript" | "javascript")
                    )
                {
                    return invariant(format!(
                        "Web semantic dependency site {} concrete target {} must declare language=typescript or javascript",
                        site.id, target.id
                    ));
                }
            }
        }

        let expected_edge_kind = semantic_edge_kind_for_site(site, strict_dependency_site)
            .expect("semantic site kind matched above");
        // Rust HIR sites currently use one condition for every target. Web
        // conditional exports may narrow each candidate edge to its own
        // browser/server/package branch while the site carries their union.
        let require_same_condition = rust_semantic_site
            || go_semantic_site
            || framework_semantic_site
            || (web_semantic_site && site.kind == "call");
        for &edge in index.edges_of_site(position) {
            let effective_evidence = effective_edge_evidence(edge, Some(site), edge_evidence);
            if edge.kind != expected_edge_kind {
                return invariant(format!(
                    "semantic dependency site {} requires {expected_edge_kind} edges, found {}",
                    site.id, edge.kind
                ));
            }
            if primary_evidence_anchor(&site.evidence[0])
                != primary_evidence_anchor(&effective_evidence[0])
            {
                return invariant(format!(
                    "semantic edge {} primary evidence anchor does not match dependency site {}",
                    edge.id, site.id
                ));
            }
            if require_same_condition && !conditions_equivalent(&edge.condition, &site.condition) {
                return invariant(format!(
                    "semantic edge {} condition does not match dependency site {}",
                    edge.id, site.id
                ));
            }
            if framework_semantic_site {
                validate_framework_edge_contract(nodes, site, edge, effective_evidence)?;
            }
        }
        Ok(())
    };
    check_all(&index.sites, LogicalProfileIds::new, check_site)
}

fn is_common_semantic_edge_kind(kind: &str) -> bool {
    matches!(kind, "type_uses" | "references" | "calls" | "may_call")
}

fn is_framework_semantic_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "component" | "route" | "server_function" | "middleware"
    )
}

fn is_framework_semantic_site_kind(kind: &str) -> bool {
    matches!(
        kind,
        "renders"
            | "hydrates"
            | "client_boundary"
            | "server_boundary"
            | "route_entry"
            | "parent_route"
            | "loads"
            | "before_load"
            | "navigates_to"
            | "masks_to"
            | "rpc_call"
            | "client_stub_for"
            | "handled_by"
            | "uses_middleware"
            | "implemented_by"
            | "declared_in"
    )
}

/// Framework abstraction -> implementing symbol (system design §7.5.1).
const FRAMEWORK_IMPLEMENTATION_KIND: &str = "implemented_by";
/// Framework abstraction -> declaring repository file (system design §7.5.1).
const FRAMEWORK_DECLARATION_KIND: &str = "declared_in";

fn is_framework_code_link_kind(kind: &str) -> bool {
    matches!(
        kind,
        FRAMEWORK_IMPLEMENTATION_KIND | FRAMEWORK_DECLARATION_KIND
    )
}

fn is_framework_semantic_edge(edge: &GraphEdge, evidence: &[Evidence]) -> bool {
    is_framework_semantic_site_kind(&edge.kind)
        && (edge.phase == Phase::Semantic
            || evidence
                .first()
                .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic))
}

fn is_definition_relation_kind(kind: &str) -> bool {
    matches!(kind, "declares" | "extends" | "implements" | "instantiates")
}

fn is_semantic_definition_relation(edge: &GraphEdge, evidence: &[Evidence]) -> bool {
    is_definition_relation_kind(edge.kind.as_str())
        && (edge.phase == Phase::Semantic
            || evidence
                .first()
                .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic))
}

fn validate_definition_relation_endpoints(
    nodes: &NodesById<'_>,
    edge: &GraphEdge,
) -> Result<(), ProtocolError> {
    let source = nodes
        .get(edge.source.as_str())
        .expect("base validation requires relation sources to exist");
    let target = nodes
        .get(edge.target.as_str())
        .expect("base validation requires relation targets to exist");

    let valid = match edge.kind.as_str() {
        "declares" => {
            !matches!(source.kind.as_str(), "external_system" | "unknown_target")
                && !matches!(target.kind.as_str(), "external_system" | "unknown_target")
        }
        "extends" | "implements" => {
            source.kind == "type" && matches!(target.kind.as_str(), "type" | "external_system")
        }
        "instantiates" => {
            matches!(source.kind.as_str(), "symbol" | "type")
                && matches!(target.kind.as_str(), "symbol" | "type" | "external_system")
        }
        _ => true,
    };
    if !valid {
        return invariant(format!(
            "semantic definition relation {} of kind {} has incompatible endpoints {} ({}) -> {} ({})",
            edge.id, edge.kind, source.id, source.kind, target.id, target.kind
        ));
    }

    let source_language = source.properties.get("language").and_then(Value::as_str);
    let target_language = target.properties.get("language").and_then(Value::as_str);
    if let (Some(source_language), Some(target_language)) = (source_language, target_language)
        && source_language != target_language
        && !matches!(
            (source_language, target_language),
            ("typescript", "javascript") | ("javascript", "typescript")
        )
    {
        return invariant(format!(
            "semantic definition relation {} crosses languages from {source_language:?} to {target_language:?}",
            edge.id
        ));
    }
    Ok(())
}

fn is_rust_import_site_kind(kind: &str) -> bool {
    matches!(kind, "rust_use" | "rust_reexport")
}

fn is_evidence_driven_semantic_site(site: &DependencySite) -> bool {
    (matches!(
        site.kind.as_str(),
        "call"
            | "type_use"
            | "value_reference"
            | "rust_use"
            | "rust_reexport"
            | "web_import"
            | "web_reexport"
    ) || is_framework_semantic_site_kind(&site.kind))
        && site
            .evidence
            .first()
            .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic)
}

/// The first source fallback site of a Rust profile that HIR did not refine.
///
/// The Rust worker unions the HIR delta into its syntax graph, so a module
/// `use` keeps its file-level source `rust_use` / `rust_reexport` site even
/// after rust-analyzer resolved the same occurrence. That syntax site is not a
/// fallback for a missing HIR result: a semantic site of the same kind cites
/// its primary source evidence as supporting evidence. A source `type_use`
/// site, on the other hand, exists only for an occurrence HIR did not refine,
/// so it always counts.
fn unrefined_rust_source_fallback_site<'a>(
    sites: &'a BTreeMap<String, DependencySite>,
    profile_id: &str,
) -> Option<&'a DependencySite> {
    let refined_imports: BTreeSet<_> = sites
        .values()
        .filter(|site| {
            site.profile_id == profile_id
                && is_rust_import_site_kind(&site.kind)
                && is_evidence_driven_semantic_site(site)
        })
        .flat_map(|site| {
            site.evidence[1..]
                .iter()
                .filter(|evidence| {
                    evidence.kind == EvidenceKind::Source && has_complete_span(evidence)
                })
                .map(move |evidence| (site.kind.as_str(), primary_evidence_anchor(evidence)))
        })
        .collect();
    sites.values().find(|site| {
        site.profile_id == profile_id
            && source_fallback_edge_kind_for_site(site).is_some()
            && !(is_rust_import_site_kind(&site.kind)
                && has_complete_span(&site.evidence[0])
                && refined_imports.contains(&(
                    site.kind.as_str(),
                    primary_evidence_anchor(&site.evidence[0]),
                )))
    })
}

fn source_fallback_edge_kind_for_site(site: &DependencySite) -> Option<&'static str> {
    if site
        .evidence
        .first()
        .is_none_or(|evidence| evidence.kind != EvidenceKind::Source)
    {
        return None;
    }
    match site.kind.as_str() {
        "type_use" => Some("type_uses"),
        "rust_use" => Some("imports"),
        "rust_reexport" => Some("reexports"),
        _ => None,
    }
}

fn validate_source_fallback_site(
    nodes: &NodesById<'_>,
    site: &DependencySite,
) -> Result<(), ProtocolError> {
    validate_primary_source_evidence(
        Owner {
            prefix: "source fallback dependency site",
            id: &site.id,
        },
        &site.evidence,
    )?;
    if site.kind == "type_use" && site.precision != Precision::Heuristic {
        return invariant(format!(
            "source fallback type-use site {} must use heuristic precision",
            site.id
        ));
    }
    if site.kind == "type_use"
        && matches!(
            site.resolution_status,
            ResolutionStatus::Resolved | ResolutionStatus::Candidates
        )
    {
        for target_id in &site.target_ids {
            let target = nodes
                .get(target_id.as_str())
                .expect("base validation requires dependency-site targets to exist");
            if target.kind != "type" {
                return invariant(format!(
                    "resolved source fallback type-use site {} target {} must be a type node",
                    site.id, target.id
                ));
            }
        }
    }
    Ok(())
}

fn validate_source_fallback_edge(
    site: &DependencySite,
    edge: &GraphEdge,
    edge_evidence: &[Evidence],
    expected_kind: &str,
) -> Result<(), ProtocolError> {
    if edge.kind != expected_kind {
        return invariant(format!(
            "source dependency site requires {expected_kind} edges, found {}",
            edge.kind
        ));
    }
    if edge.phase != Phase::Source {
        return invariant(format!(
            "source fallback edge {} of kind {} must use phase=source",
            edge.id, edge.kind
        ));
    }
    let site_primary = validate_primary_source_evidence(
        Owner {
            prefix: "source fallback dependency site",
            id: &site.id,
        },
        &site.evidence,
    )?;
    let edge_primary = validate_primary_source_evidence(
        Owner {
            prefix: "source fallback edge",
            id: &edge.id,
        },
        edge_evidence,
    )?;
    if primary_evidence_anchor(site_primary) != primary_evidence_anchor(edge_primary) {
        return invariant(format!(
            "source fallback edge {} primary evidence anchor does not match dependency site {}",
            edge.id, site.id
        ));
    }
    if !conditions_equivalent(&edge.condition, &site.condition) {
        return invariant(format!(
            "source fallback edge {} condition does not match dependency site {}",
            edge.id, site.id
        ));
    }
    if edge.source != site.source {
        return invariant(format!(
            "source fallback edge {} source does not match dependency site {}",
            edge.id, site.id
        ));
    }
    if edge.resolution_status != site.resolution_status {
        return invariant(format!(
            "source fallback edge {} status does not match dependency site {}",
            edge.id, site.id
        ));
    }
    if edge.precision != site.precision {
        return invariant(format!(
            "source fallback edge {} precision does not match dependency site {}",
            edge.id, site.id
        ));
    }
    Ok(())
}

fn semantic_edge_kind_for_site(
    site: &DependencySite,
    strict_dependency_site: bool,
) -> Option<&'static str> {
    match site.kind.as_str() {
        "call" if site.resolution_status == ResolutionStatus::Candidates => Some("may_call"),
        "call" => Some("calls"),
        "type_use" if strict_dependency_site => Some("type_uses"),
        "value_reference" if strict_dependency_site => Some("references"),
        "rust_use" if strict_dependency_site => Some("imports"),
        "rust_reexport" if strict_dependency_site => Some("reexports"),
        "web_import" if strict_dependency_site => Some("imports"),
        "web_reexport" if strict_dependency_site => Some("reexports"),
        kind if strict_dependency_site && is_framework_semantic_site_kind(kind) => {
            Some(match kind {
                "renders" => "renders",
                "hydrates" => "hydrates",
                "client_boundary" => "client_boundary",
                "server_boundary" => "server_boundary",
                "route_entry" => "route_entry",
                "parent_route" => "parent_route",
                "loads" => "loads",
                "before_load" => "before_load",
                "navigates_to" => "navigates_to",
                "masks_to" => "masks_to",
                "rpc_call" => "rpc_call",
                "client_stub_for" => "client_stub_for",
                "handled_by" => "handled_by",
                "uses_middleware" => "uses_middleware",
                "implemented_by" => "implemented_by",
                "declared_in" => "declared_in",
                _ => unreachable!("framework site kind checked above"),
            })
        }
        _ => None,
    }
}

fn is_go_semantic_dependency_site(site: &DependencySite, source: &GraphNode) -> bool {
    site.kind == "value_reference"
        && (source.properties.get("language").and_then(Value::as_str) == Some("go")
            || site.evidence.first().is_some_and(|evidence| {
                evidence.kind == EvidenceKind::Semantic && evidence.extractor == "go-types"
            }))
}

fn is_rust_semantic_dependency_site(site: &DependencySite, source: &GraphNode) -> bool {
    is_rust_import_site_kind(site.kind.as_str())
        || (site.kind == "type_use"
            && source.properties.get("language").and_then(Value::as_str) == Some("rust"))
        || (site.kind == "call"
            && (source.properties.get("language").and_then(Value::as_str) == Some("rust")
                || site.evidence.first().is_some_and(|evidence| {
                    evidence.kind == EvidenceKind::Semantic
                        && evidence.extractor.starts_with("rust-analyzer")
                })))
}

// A TypeScript typeof query names a value, while ordinary type references name types.
fn valid_semantic_type_target(site: &DependencySite, target: &GraphNode, web: bool) -> bool {
    let value_query = web
        && site.evidence.first().is_some_and(|evidence| {
            evidence
                .properties
                .get("occurrence_kind")
                .and_then(Value::as_str)
                == Some("type_query")
        });
    if value_query {
        target.kind == "symbol"
            || (target.kind == "type"
                && matches!(
                    target.properties.get("type_kind").and_then(Value::as_str),
                    Some("class" | "enum")
                ))
    } else {
        target.kind == "type"
    }
}

fn is_web_semantic_dependency_site(site: &DependencySite, source: &GraphNode) -> bool {
    matches!(site.kind.as_str(), "web_import" | "web_reexport")
        || (matches!(site.kind.as_str(), "call" | "type_use")
            && matches!(
                source.properties.get("language").and_then(Value::as_str),
                Some("typescript" | "javascript")
            ))
}

fn is_payload_event(event: &ProtocolEvent) -> bool {
    matches!(
        event,
        ProtocolEvent::ProfileDeclared(_)
            | ProtocolEvent::NodeUpsert(_)
            | ProtocolEvent::EdgeUpsert(_)
            | ProtocolEvent::DependencySite(_)
            | ProtocolEvent::Diagnostic(_)
            | ProtocolEvent::FileCompleted(_)
    )
}

fn validate_profile(profile: &Profile) -> Result<(), ProtocolError> {
    require_non_empty("profile.id", &profile.id)?;
    require_non_empty("profile.language", &profile.language)?;
    if let Some(toolchain) = &profile.toolchain
        && !(toolchain.is_string() || toolchain.is_object())
    {
        return invariant("profile.toolchain must be a string or object".into());
    }
    Ok(())
}

fn validate_node(node: &GraphNode) -> Result<(), ProtocolError> {
    require_non_empty("node.id", &node.id)?;
    require_non_empty("node.kind", &node.kind)?;
    require_non_empty("node.locator", &node.locator)?;
    if node
        .properties
        .get("build_generated")
        .and_then(Value::as_bool)
        == Some(true)
    {
        reject_secret_like_properties(
            &format!("build-generated node {}", node.id),
            &node.properties,
        )?;
        let provenance = node
            .properties
            .get("build_provenance")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ProtocolError::Invariant(format!(
                    "build-generated node {} must include properties.build_provenance",
                    node.id
                ))
            })?;
        let identity = node
            .properties
            .get("build_identity")
            .filter(|identity| identity.is_object())
            .ok_or_else(|| {
                ProtocolError::Invariant(format!(
                    "build-generated node {} must include object properties.build_identity",
                    node.id
                ))
            })?;
        let digest = canonical_json_sha256(identity);
        if !matches_stable_id(&node.id, &node.kind, &digest) {
            let expected_id = format_stable_id(&node.kind, &digest);
            return invariant(format!(
                "build-generated node {} does not match its stable identity; expected {}",
                node.id, expected_id
            ));
        }
        for field in ["build_run_id", "profile_id", "observer", "observer_version"] {
            if provenance
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                return invariant(format!(
                    "build-generated node {} must include non-empty build_provenance.{field}",
                    node.id
                ));
            }
        }
        for field in [
            "command_plan_digest",
            "toolchain_executable_digest",
            "environment_key_set_digest",
            "validated_output_digest",
            "artifact_digest",
        ] {
            if provenance
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(|value| !is_sha256_hex(value))
            {
                return invariant(format!(
                    "build-generated node {} build_provenance.{field} must be a lowercase SHA-256 digest",
                    node.id
                ));
            }
        }
        let path = provenance
            .get("logical_artifact_path")
            .and_then(Value::as_str)
            .unwrap_or_default();
        validate_canonical_relative_path(
            SuffixedOwner {
                owner: Owner {
                    prefix: "build-generated node",
                    id: &node.id,
                },
                suffix: "logical artifact",
            },
            path,
        )?;
    }
    Ok(())
}

fn validate_edge_with_evidence(
    edge: &GraphEdge,
    evidence: &[Evidence],
) -> Result<(), ProtocolError> {
    require_non_empty("edge.id", &edge.id)?;
    require_non_empty("edge.source", &edge.source)?;
    require_non_empty("edge.target", &edge.target)?;
    require_non_empty("edge.kind", &edge.kind)?;
    require_non_empty("edge.profile_id", &edge.profile_id)?;
    if let Some(site_id) = &edge.site_id {
        require_non_empty("edge.site_id", site_id)?;
    }
    validate_condition(&edge.condition)?;
    validate_dependency_evidence(
        "edge",
        evidence,
        matches!(edge.phase, Phase::Source | Phase::Semantic)
            && !evidence
                .first()
                .is_some_and(is_cross_language_artifact_evidence),
    )?;
    if edge.phase == Phase::Build {
        if edge.precision != Precision::Observed {
            return invariant(format!(
                "build edge {} must use precision=observed",
                edge.id
            ));
        }
        build_provenance(
            Owner {
                prefix: "build edge",
                id: &edge.id,
            },
            &edge.profile_id,
            evidence,
        )?;
    } else if evidence.first().is_some_and(is_observed_build_evidence) {
        return invariant(format!(
            "edge {} with primary build evidence must use phase=build",
            edge.id
        ));
    }
    Ok(())
}

fn validate_site(site: &DependencySite) -> Result<(), ProtocolError> {
    require_non_empty("dependency_site.id", &site.id)?;
    require_non_empty("dependency_site.source", &site.source)?;
    require_non_empty("dependency_site.kind", &site.kind)?;
    require_non_empty("dependency_site.profile_id", &site.profile_id)?;
    for target in &site.target_ids {
        require_non_empty("dependency_site.target_ids[]", target)?;
    }
    if let Some(reason) = &site.reason {
        require_non_empty("dependency_site.reason", reason)?;
    }
    validate_condition(&site.condition)?;
    let build = site
        .evidence
        .first()
        .is_some_and(is_observed_build_evidence);
    validate_dependency_evidence(
        "dependency_site",
        &site.evidence,
        !build
            && !site
                .evidence
                .first()
                .is_some_and(is_cross_language_artifact_evidence),
    )?;
    if build {
        if site.precision != Precision::Observed {
            return invariant(format!(
                "build dependency site {} must use precision=observed",
                site.id
            ));
        }
        build_provenance(
            &format!("build dependency site {}", site.id),
            &site.profile_id,
            &site.evidence,
        )?;
    } else if site.evidence.iter().any(is_observed_build_evidence) {
        return invariant(format!(
            "dependency site {} must place build evidence first",
            site.id
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct BuildProvenance<'a> {
    run_id: &'a str,
    profile_id: &'a str,
    command_plan_digest: &'a str,
    toolchain_executable_digest: &'a str,
    environment_key_set_digest: &'a str,
    validated_output_digest: &'a str,
    extractor: &'a str,
    extractor_version: &'a str,
}

impl BuildProvenance<'_> {
    fn same_attempt(self, other: Self) -> bool {
        self.run_id == other.run_id
            && self.profile_id == other.profile_id
            && self.command_plan_digest == other.command_plan_digest
            && self.toolchain_executable_digest == other.toolchain_executable_digest
            && self.environment_key_set_digest == other.environment_key_set_digest
            && self.validated_output_digest == other.validated_output_digest
            && self.extractor == other.extractor
            && self.extractor_version == other.extractor_version
    }
}

fn build_provenance<'a>(
    owner: impl fmt::Display + Copy,
    profile_id: &str,
    evidence: &'a [Evidence],
) -> Result<BuildProvenance<'a>, ProtocolError> {
    let primary = evidence
        .first()
        .ok_or_else(|| ProtocolError::Invariant(format!("{owner} has no primary evidence")))?;
    if primary.kind != EvidenceKind::Build {
        return invariant(format!("{owner} primary evidence must use kind=build"));
    }
    for item in evidence {
        reject_secret_like_properties(owner, &item.properties)?;
    }
    let required = |field: &str| {
        primary
            .properties
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ProtocolError::Invariant(format!(
                    "{owner} primary evidence must include non-empty properties.{field}"
                ))
            })
    };
    let provenance = BuildProvenance {
        run_id: required("build_run_id")?,
        profile_id: required("profile_id")?,
        command_plan_digest: required("command_plan_digest")?,
        toolchain_executable_digest: required("toolchain_executable_digest")?,
        environment_key_set_digest: required("environment_key_set_digest")?,
        validated_output_digest: required("validated_output_digest")?,
        extractor: &primary.extractor,
        extractor_version: &primary.extractor_version,
    };
    if provenance.profile_id != profile_id {
        return invariant(format!(
            "{owner} profile {profile_id:?} disagrees with build evidence profile {:?}",
            provenance.profile_id
        ));
    }
    for (field, digest) in [
        ("command_plan_digest", provenance.command_plan_digest),
        (
            "toolchain_executable_digest",
            provenance.toolchain_executable_digest,
        ),
        (
            "environment_key_set_digest",
            provenance.environment_key_set_digest,
        ),
        (
            "validated_output_digest",
            provenance.validated_output_digest,
        ),
    ] {
        if !is_sha256_hex(digest) {
            return invariant(format!(
                "{owner} properties.{field} must be a lowercase SHA-256 digest"
            ));
        }
    }
    if !has_complete_span(primary) {
        let logical_path = required("logical_artifact_path")?;
        validate_canonical_relative_path(
            SuffixedOwner {
                owner,
                suffix: "properties.logical_artifact_path",
            },
            logical_path,
        )?;
        if !is_sha256_hex(required("artifact_digest")?) {
            return invariant(format!(
                "{owner} properties.artifact_digest must be a lowercase SHA-256 digest"
            ));
        }
    }
    Ok(provenance)
}

/// Computes the stable ID for one observed build dependency site. Attempt IDs
/// are deliberately excluded so identical validated output keeps graph
/// identity across repeated supervised runs.
pub fn build_site_stable_id(site: &DependencySite) -> Result<String, ProtocolError> {
    let primary = site
        .evidence
        .first()
        .ok_or_else(|| ProtocolError::Invariant("build site has no evidence".into()))?;
    build_provenance(
        &format!("build dependency site {}", site.id),
        &site.profile_id,
        &site.evidence,
    )?;
    let properties = &primary.properties;
    let anchor = if has_complete_span(primary) {
        json!({
            "path": primary.path,
            "start_line": primary.start_line,
            "start_column": primary.start_column,
            "end_line": primary.end_line,
            "end_column": primary.end_column,
        })
    } else {
        json!({
            "logical_artifact_path": properties.get("logical_artifact_path"),
            "artifact_digest": properties.get("artifact_digest"),
        })
    };
    let mut identity = json!({
        "kind": site.kind,
        "source": site.source,
        "specifier": site.specifier,
        "profile_id": site.profile_id,
        "condition": site.condition.canonicalized(),
        "resolution_status": site.resolution_status,
        "precision": "observed",
        "observer": primary.extractor,
        "observer_version": primary.extractor_version,
        "validated_output_digest": properties.get("validated_output_digest"),
        "anchor": anchor,
    });
    if let Some(contract_version) = properties.get("contract_version") {
        identity["contract_version"] = contract_version.clone();
        identity["reason"] = site.reason.clone().map_or(Value::Null, Value::String);
    }
    Ok(stable_id_from_value("site", &identity))
}

/// Computes the stable ID for an observed build edge. Its phase is included so
/// a matching source/semantic relationship remains a separate evidence layer.
pub fn build_edge_stable_id(edge: &GraphEdge) -> Result<String, ProtocolError> {
    build_edge_stable_id_with_evidence(edge, &edge.evidence)
}

fn build_edge_stable_id_with_evidence(
    edge: &GraphEdge,
    evidence: &[Evidence],
) -> Result<String, ProtocolError> {
    if edge.phase != Phase::Build {
        return invariant("build edge stable ID requires phase=build".into());
    }
    let site_id = edge.site_id.as_deref().ok_or_else(|| {
        ProtocolError::Invariant(format!("build edge {} must reference a site", edge.id))
    })?;
    let mut identity = json!({
        "kind": edge.kind,
        "site_id": site_id,
        "target": edge.target,
        "phase": "build",
    });
    if let Some(contract_version) = evidence
        .first()
        .and_then(|evidence| evidence.properties.get("contract_version"))
    {
        identity["contract_version"] = contract_version.clone();
    }
    Ok(stable_id_from_value("edge", &identity))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn reject_secret_like_properties(
    owner: impl fmt::Display + Copy,
    properties: &crate::Properties,
) -> Result<(), ProtocolError> {
    fn visit(owner: impl fmt::Display + Copy, value: &Value) -> Result<(), ProtocolError> {
        match value {
            Value::Object(object) => {
                for (key, value) in object {
                    let upper = key.to_ascii_uppercase();
                    if [
                        "TOKEN",
                        "SECRET",
                        "PASSWORD",
                        "PASSWD",
                        "API_KEY",
                        "PRIVATE_KEY",
                        "CREDENTIAL",
                        "AUTH",
                        "COOKIE",
                        "SESSION",
                    ]
                    .iter()
                    .any(|part| upper.contains(part))
                    {
                        return invariant(format!(
                            "{owner} contains forbidden secret-like property key"
                        ));
                    }
                    visit(owner, value)?;
                }
            }
            Value::Array(values) => {
                for value in values {
                    visit(owner, value)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    visit(
        owner,
        &Value::Object(properties.clone().into_iter().collect()),
    )
}

fn validate_semantic_node(node: &GraphNode) -> Result<(), ProtocolError> {
    // `route` existed in the protocol-v1 source graph before the framework
    // semantic contract. It opts into the strict identity only by carrying the
    // canonical identity; semantic framework edges require that opt-in below.
    if is_framework_semantic_node_kind(&node.kind)
        && !node.properties.contains_key("canonical_identity")
    {
        return Ok(());
    }
    let kind_property = match node.kind.as_str() {
        "symbol" => "symbol_kind",
        "type" => "type_kind",
        "component" => "component_kind",
        "route" => "route_kind",
        "server_function" => "server_function_kind",
        "middleware" => "middleware_kind",
        _ => return Ok(()),
    };
    let package_locator = required_node_property(node, "package_locator")?;
    let semantic_kind = required_node_property(node, kind_property)?;
    let identity = node.properties.get("canonical_identity").ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "{} node {} must include properties.canonical_identity",
            node.kind, node.id
        ))
    })?;
    if !identity.is_object() {
        return invariant(format!(
            "{} node {} canonical_identity must be an object",
            node.kind, node.id
        ));
    }
    if matches!(node.kind.as_str(), "symbol" | "type") {
        let language = required_node_property(node, "language")?;
        for (field, expected) in [
            ("language", language),
            ("package_locator", package_locator),
            (kind_property, semantic_kind),
        ] {
            let found = required_identity_string(identity, field, &node.id)?;
            if found != expected {
                return invariant(format!(
                    "{} node {} property {field}={expected:?} disagrees with canonical_identity value {found:?}",
                    node.kind, node.id
                ));
            }
        }
    } else {
        let framework = required_node_property(node, "framework")?;
        let environment = required_node_property(node, "environment")?;
        required_node_property(node, "profile_id")?;
        for (field, expected) in [
            ("framework", framework),
            ("package_locator", package_locator),
            (kind_property, semantic_kind),
            ("environment", environment),
        ] {
            let found = required_identity_string(identity, field, &node.id)?;
            if found != expected {
                return invariant(format!(
                    "{} node {} property {field}={expected:?} disagrees with canonical_identity value {found:?}",
                    node.kind, node.id
                ));
            }
        }
    }

    match node.kind.as_str() {
        "symbol" => validate_symbol_identity(identity, &node.id)?,
        "type" => {
            required_identity_string(identity, "resolver_identity", &node.id)?;
        }
        "component" | "server_function" => {
            validate_framework_identity_base(identity, &node.id)?;
            required_identity_string(identity, "resolver_identity", &node.id)?;
        }
        "route" => {
            validate_framework_identity_base(identity, &node.id)?;
            required_identity_string(identity, "router_instance", &node.id)?;
            let pattern = required_identity_string(identity, "route_pattern", &node.id)?;
            if !pattern.starts_with('/') {
                return invariant(format!(
                    "route node {} canonical_identity.route_pattern must start with /",
                    node.id
                ));
            }
        }
        "middleware" => {
            validate_framework_identity_base(identity, &node.id)?;
            required_identity_string(identity, "resolver_identity", &node.id)?;
            required_identity_string(identity, "scope", &node.id)?;
        }
        _ => unreachable!("semantic node kind matched above"),
    }

    let digest = canonical_json_sha256(identity);
    if !matches_stable_id(&node.id, &node.kind, &digest) {
        let expected_id = format_stable_id(&node.kind, &digest);
        return invariant(format!(
            "{} node {} does not match its canonical identity; expected {}",
            node.kind, node.id, expected_id
        ));
    }
    Ok(())
}

fn validate_framework_identity_base(identity: &Value, node_id: &str) -> Result<(), ProtocolError> {
    let framework = required_identity_string(identity, "framework", node_id)?;
    if !matches!(
        framework,
        "next" | "astro" | "tanstack-router" | "tanstack-start"
    ) {
        return invariant(format!(
            "framework semantic node {node_id} has unsupported framework {framework:?}"
        ));
    }
    required_identity_string(identity, "environment", node_id)?;
    Ok(())
}

fn required_node_property<'a>(node: &'a GraphNode, field: &str) -> Result<&'a str, ProtocolError> {
    node.properties
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "{} node {} must include non-empty properties.{field}",
                node.kind, node.id
            ))
        })
}

fn required_identity_string<'a>(
    identity: &'a Value,
    field: &str,
    node_id: &str,
) -> Result<&'a str, ProtocolError> {
    identity
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "semantic node {node_id} canonical_identity.{field} must be a non-empty string"
            ))
        })
}

fn validate_symbol_identity(identity: &Value, node_id: &str) -> Result<(), ProtocolError> {
    let identity_kind = required_identity_string(identity, "identity_kind", node_id)?;
    let symbol_kind = required_identity_string(identity, "symbol_kind", node_id)?;
    if let Some(expected) = reserved_symbol_identity_kind(symbol_kind)
        && identity_kind != expected
    {
        return invariant(format!(
            "symbol node {node_id} symbol_kind {symbol_kind:?} requires canonical_identity.identity_kind={expected:?}"
        ));
    }

    match identity_kind {
        "named" => {
            required_identity_string(identity, "resolver_identity", node_id)?;
            return Ok(());
        }
        "local" | "anonymous" | "generated" => {}
        other => {
            return invariant(format!(
                "symbol node {node_id} canonical_identity.identity_kind has unsupported value {other:?}"
            ));
        }
    }

    let has_origin = ["enclosing_symbol", "generated_from"].iter().any(|field| {
        identity
            .get(*field)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    });
    if !has_origin {
        return invariant(format!(
            "{identity_kind} symbol node {node_id} canonical_identity must include enclosing_symbol or generated_from"
        ));
    }
    let relative_path = required_identity_string(identity, "relative_path", node_id)?;
    validate_canonical_relative_path("symbol canonical_identity.relative_path", relative_path)?;
    let span = identity.get("span").ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "symbol node {node_id} local canonical_identity must include span"
        ))
    })?;
    validate_identity_span(span, node_id)
}

fn reserved_symbol_identity_kind(symbol_kind: &str) -> Option<&'static str> {
    if symbol_kind.starts_with("local_") || symbol_kind == "parameter" {
        Some("local")
    } else if symbol_kind.starts_with("anonymous_") || matches!(symbol_kind, "closure" | "lambda") {
        Some("anonymous")
    } else if symbol_kind.starts_with("generated_") {
        Some("generated")
    } else {
        None
    }
}

fn validate_identity_span(span: &Value, node_id: &str) -> Result<(), ProtocolError> {
    let coordinate = |field: &str| -> Result<u32, ProtocolError> {
        let value = span.get(field).and_then(Value::as_u64).ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "symbol node {node_id} canonical_identity.span.{field} must be a positive integer"
            ))
        })?;
        let value = u32::try_from(value).map_err(|_| {
            ProtocolError::Invariant(format!(
                "symbol node {node_id} canonical_identity.span.{field} exceeds u32"
            ))
        })?;
        if value == 0 {
            return invariant(format!(
                "symbol node {node_id} canonical_identity.span.{field} must be at least 1"
            ));
        }
        Ok(value)
    };
    let start = (coordinate("start_line")?, coordinate("start_column")?);
    let end = (coordinate("end_line")?, coordinate("end_column")?);
    if end < start {
        return invariant(format!(
            "symbol node {node_id} canonical identity span end precedes start"
        ));
    }
    Ok(())
}

/// The ID that the semantic contract requires of an edge of a dependency site.
#[must_use]
pub fn semantic_edge_id(kind: &str, site_id: &str, target: &str) -> String {
    format_stable_id("edge", &semantic_edge_id_digest(kind, site_id, target))
}

/// The ID that the semantic contract requires of a definition relation.
#[must_use]
pub fn semantic_definition_relation_id(
    condition: &Condition,
    kind: &str,
    path: &str,
    logical_profile_id: &str,
    source: &str,
    span: SourceSpan,
    target: &str,
) -> String {
    let digest = semantic_definition_relation_id_digest(
        condition,
        kind,
        path,
        logical_profile_id,
        source,
        span,
        target,
    );
    format_stable_id("edge", &digest)
}

/// The ID that the semantic contract requires of a dependency site.
#[must_use]
pub fn semantic_site_id(
    condition: &Condition,
    kind: &str,
    path: &str,
    logical_profile_id: &str,
    source: &str,
    span: SourceSpan,
) -> String {
    let digest = semantic_site_id_digest(condition, kind, path, logical_profile_id, source, span);
    format_stable_id("site", &digest)
}

fn semantic_edge_id_digest(kind: &str, site_id: &str, target: &str) -> [u8; 32] {
    // Keys are in strictly sorted ASCII order: kind < site_id < target.
    let mut writer = Sha256Writer::new();
    writer
        .write_all(b"{\"kind\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, kind).expect("hashing cannot fail");
    writer
        .write_all(b",\"site_id\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, site_id).expect("hashing cannot fail");
    writer
        .write_all(b",\"target\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, target).expect("hashing cannot fail");
    writer.write_all(b"}").expect("hashing cannot fail");
    writer.finish()
}

fn semantic_definition_relation_id_digest(
    condition: &Condition,
    kind: &str,
    path: &str,
    logical_profile_id: &str,
    source: &str,
    span: SourceSpan,
    target: &str,
) -> [u8; 32] {
    // Keys are in strictly sorted ASCII order:
    // condition < kind < path < profile_id < source < span < target,
    // and inside span: end_column < end_line < start_column < start_line.
    let mut writer = Sha256Writer::new();
    writer
        .write_all(b"{\"condition\":")
        .expect("hashing cannot fail");
    write_canonical_condition(condition, &mut writer).expect("hashing cannot fail");
    writer
        .write_all(b",\"kind\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, kind).expect("hashing cannot fail");
    writer
        .write_all(b",\"path\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, path).expect("hashing cannot fail");
    writer
        .write_all(b",\"profile_id\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, logical_profile_id).expect("hashing cannot fail");
    writer
        .write_all(b",\"source\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, source).expect("hashing cannot fail");
    write!(
        writer,
        ",\"span\":{{\"end_column\":{},\"end_line\":{},\"start_column\":{},\"start_line\":{}}},\"target\":",
        span.end_column, span.end_line, span.start_column, span.start_line
    )
    .expect("hashing cannot fail");
    write_json_str(&mut writer, target).expect("hashing cannot fail");
    writer.write_all(b"}").expect("hashing cannot fail");
    writer.finish()
}

fn semantic_site_id_digest(
    condition: &Condition,
    kind: &str,
    path: &str,
    logical_profile_id: &str,
    source: &str,
    span: SourceSpan,
) -> [u8; 32] {
    // Keys are in strictly sorted ASCII order:
    // condition < kind < path < profile_id < source < span,
    // and inside span: end_column < end_line < start_column < start_line.
    let mut writer = Sha256Writer::new();
    writer
        .write_all(b"{\"condition\":")
        .expect("hashing cannot fail");
    write_canonical_condition(condition, &mut writer).expect("hashing cannot fail");
    writer
        .write_all(b",\"kind\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, kind).expect("hashing cannot fail");
    writer
        .write_all(b",\"path\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, path).expect("hashing cannot fail");
    writer
        .write_all(b",\"profile_id\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, logical_profile_id).expect("hashing cannot fail");
    writer
        .write_all(b",\"source\":")
        .expect("hashing cannot fail");
    write_json_str(&mut writer, source).expect("hashing cannot fail");
    write!(
        writer,
        ",\"span\":{{\"end_column\":{},\"end_line\":{},\"start_column\":{},\"start_line\":{}}}}}",
        span.end_column, span.end_line, span.start_column, span.start_line
    )
    .expect("hashing cannot fail");
    writer.finish()
}

fn validate_semantic_edge(
    edge: &GraphEdge,
    evidence: &[Evidence],
    linked_to_strict_site: bool,
    logical_profile_id: &str,
) -> Result<(), ProtocolError> {
    if is_semantic_definition_relation(edge, evidence) {
        return validate_semantic_definition_relation(edge, evidence, logical_profile_id);
    }
    if !is_common_semantic_edge_kind(edge.kind.as_str())
        && !linked_to_strict_site
        && !is_framework_semantic_edge(edge, evidence)
    {
        return Ok(());
    }
    if edge.phase != Phase::Semantic {
        return invariant(format!(
            "semantic edge {} of kind {} must use phase=semantic",
            edge.id, edge.kind
        ));
    }
    let site_id = edge.site_id.as_deref().ok_or_else(|| {
        ProtocolError::Invariant(format!(
            "semantic edge {} of kind {} must reference a dependency site",
            edge.id, edge.kind
        ))
    })?;
    let owner = Owner {
        prefix: "semantic edge",
        id: &edge.id,
    };
    let primary = validate_primary_semantic_evidence(owner, evidence)?;
    validate_semantic_resolution(owner, edge.resolution_status, edge.precision)?;
    match edge.kind.as_str() {
        "calls" if edge.resolution_status == ResolutionStatus::Candidates => {
            return invariant(format!(
                "direct calls edge {} cannot use candidates; emit may_call edges",
                edge.id
            ));
        }
        "references" if edge.resolution_status == ResolutionStatus::Candidates => {
            return invariant(format!(
                "value-reference edge {} cannot use candidates",
                edge.id
            ));
        }
        "may_call"
            if edge.resolution_status != ResolutionStatus::Candidates
                || edge.precision != Precision::Overapprox =>
        {
            return invariant(format!(
                "may_call edge {} must use candidates/overapprox",
                edge.id
            ));
        }
        "may_call" => {
            validate_candidate_algorithm(
                Owner {
                    prefix: "may_call edge",
                    id: &edge.id,
                },
                primary,
            )?;
        }
        _ => {}
    }
    let digest = semantic_edge_id_digest(&edge.kind, site_id, &edge.target);
    if !matches_stable_id(&edge.id, "edge", &digest) {
        let expected_id = format_stable_id("edge", &digest);
        return invariant(format!(
            "semantic edge {} does not match its canonical identity; expected {}",
            edge.id, expected_id
        ));
    }
    Ok(())
}

fn validate_semantic_definition_relation(
    edge: &GraphEdge,
    evidence: &[Evidence],
    logical_profile_id: &str,
) -> Result<(), ProtocolError> {
    if edge.phase != Phase::Semantic {
        return invariant(format!(
            "semantic definition relation {} of kind {} must use phase=semantic",
            edge.id, edge.kind
        ));
    }
    if edge.site_id.is_some() {
        return invariant(format!(
            "semantic definition relation {} of kind {} must remain site-less",
            edge.id, edge.kind
        ));
    }
    if edge.resolution_status != ResolutionStatus::Resolved || edge.precision != Precision::Exact {
        return invariant(format!(
            "semantic definition relation {} of kind {} must use resolved/exact",
            edge.id, edge.kind
        ));
    }
    let primary = validate_primary_semantic_evidence(
        Owner {
            prefix: "semantic definition relation",
            id: &edge.id,
        },
        evidence,
    )?;
    let digest = semantic_definition_relation_id_digest(
        &edge.condition,
        &edge.kind,
        primary
            .path
            .as_deref()
            .expect("complete semantic evidence path"),
        logical_profile_id,
        &edge.source,
        SourceSpan::of_evidence(primary).expect("complete semantic evidence span"),
        &edge.target,
    );
    if !matches_stable_id(&edge.id, "edge", &digest) {
        let expected_id = format_stable_id("edge", &digest);
        return invariant(format!(
            "semantic definition relation {} does not match its canonical identity; expected {}",
            edge.id, expected_id
        ));
    }
    Ok(())
}

fn validate_semantic_site(
    site: &DependencySite,
    strict_dependency_site: bool,
    logical_profile_id: &str,
) -> Result<(), ProtocolError> {
    if semantic_edge_kind_for_site(site, strict_dependency_site).is_none() {
        return Ok(());
    }
    if site.specifier.is_empty() && !matches!(site.kind.as_str(), "web_import" | "web_reexport") {
        return invariant("semantic dependency_site.specifier must not be empty".into());
    }
    let owner = Owner {
        prefix: "semantic dependency site",
        id: &site.id,
    };
    let primary = validate_primary_semantic_evidence(owner, &site.evidence)?;
    validate_semantic_resolution(owner, site.resolution_status, site.precision)?;
    if site.kind == "call" && site.resolution_status == ResolutionStatus::Candidates {
        validate_candidate_algorithm(
            Owner {
                prefix: "candidate call site",
                id: &site.id,
            },
            primary,
        )?;
    }
    if is_framework_semantic_site_kind(&site.kind) {
        validate_framework_semantic_evidence(
            Owner {
                prefix: "framework semantic dependency site",
                id: &site.id,
            },
            &site.profile_id,
            &site.evidence,
        )?;
        if !condition_has_environment_predicate(&site.condition) {
            return invariant(format!(
                "framework semantic dependency site {} condition must include an environment predicate",
                site.id
            ));
        }
        if site.resolution_status == ResolutionStatus::Candidates {
            if !framework_site_allows_candidates(&site.kind) {
                return invariant(format!(
                    "framework semantic dependency site {} of kind {} cannot use candidates",
                    site.id, site.kind
                ));
            }
            validate_candidate_algorithm(
                Owner {
                    prefix: "candidate framework dependency site",
                    id: &site.id,
                },
                primary,
            )?;
        }
    }
    if site.kind == "value_reference" {
        if site.resolution_status == ResolutionStatus::Candidates {
            return invariant(format!(
                "value-reference dependency site {} cannot use candidates",
                site.id
            ));
        }
        if primary.extractor != "go-types" {
            return invariant(format!(
                "Go value-reference dependency site {} must use go-types primary evidence",
                site.id
            ));
        }
        for property in ["object_kind", "occurrence_kind"] {
            if primary
                .properties
                .get(property)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                return invariant(format!(
                    "Go value-reference dependency site {} primary evidence must include non-empty {property}",
                    site.id
                ));
            }
        }
    }
    if site.target_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return invariant(format!(
            "semantic dependency site {} target IDs must be unique and sorted",
            site.id
        ));
    }
    if site.resolution_status == ResolutionStatus::Unresolved && site.reason.is_none() {
        return invariant(format!(
            "unresolved semantic dependency site {} must include a reason",
            site.id
        ));
    }

    let path = primary
        .path
        .as_deref()
        .expect("primary semantic evidence has a complete span");
    let digest = semantic_site_id_digest(
        &site.condition,
        &site.kind,
        path,
        logical_profile_id,
        &site.source,
        SourceSpan::of_evidence(primary).expect("complete span"),
    );
    if !matches_stable_id(&site.id, "site", &digest) {
        let expected_id = format_stable_id("site", &digest);
        return invariant(format!(
            "semantic dependency site {} does not match its canonical identity; expected {}",
            site.id, expected_id
        ));
    }
    Ok(())
}

fn framework_site_allows_candidates(kind: &str) -> bool {
    matches!(
        kind,
        "renders"
            | "parent_route"
            | "loads"
            | "before_load"
            | "navigates_to"
            | "masks_to"
            | "rpc_call"
            | "handled_by"
            | "uses_middleware"
    )
}

fn validate_framework_semantic_evidence(
    owner: impl fmt::Display + Copy,
    profile_id: &str,
    evidence: &[Evidence],
) -> Result<(), ProtocolError> {
    let primary = evidence
        .first()
        .expect("semantic framework evidence was validated as non-empty");
    let framework = primary
        .properties
        .get("framework")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "{owner} primary evidence must include non-empty properties.framework"
            ))
        })?;
    let expected_extractor = match framework {
        "next" => "next-static-adapter",
        "astro" => "astro-static-adapter",
        "tanstack-router" => "tanstack-router-static-adapter",
        "tanstack-start" => "tanstack-start-static-adapter",
        other => {
            return invariant(format!(
                "{owner} primary evidence has unsupported framework {other:?}"
            ));
        }
    };
    if primary.extractor != expected_extractor || primary.extractor_version != "0.1.0" {
        return invariant(format!(
            "{owner} primary evidence must use {expected_extractor}@0.1.0"
        ));
    }
    for (property, expected) in [
        ("profile_id", profile_id),
        ("contract_version", "framework-semantic-graph-v1"),
    ] {
        if primary.properties.get(property).and_then(Value::as_str) != Some(expected) {
            return invariant(format!(
                "{owner} primary evidence must include properties.{property}={expected:?}"
            ));
        }
    }
    let occurrence_kind = primary
        .properties
        .get("occurrence_kind")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "{owner} primary evidence must include non-empty properties.occurrence_kind"
            ))
        })?;
    let supporting = evidence.iter().skip(1).any(|support| {
        support.kind == EvidenceKind::Source
            && has_complete_span(support)
            && primary_evidence_anchor(support) == primary_evidence_anchor(primary)
            && support.properties.get("profile_id").and_then(Value::as_str) == Some(profile_id)
            && support.properties.get("framework").and_then(Value::as_str) == Some(framework)
            && support
                .properties
                .get("occurrence_kind")
                .and_then(Value::as_str)
                == Some(occurrence_kind)
    });
    if !supporting {
        return invariant(format!(
            "{owner} must include matching source supporting evidence"
        ));
    }
    Ok(())
}

fn condition_has_environment_predicate(condition: &Condition) -> bool {
    match condition {
        Condition::Eq { key, value } => {
            key == "environment" && value.as_str().is_some_and(|value| !value.is_empty())
        }
        Condition::In { key, values } => {
            key == "environment"
                && !values.is_empty()
                && values
                    .iter()
                    .all(|value| value.as_str().is_some_and(|value| !value.is_empty()))
        }
        Condition::All { conditions } | Condition::Any { conditions } => {
            conditions.iter().any(condition_has_environment_predicate)
        }
        Condition::Not { .. } | Condition::Defined { .. } => false,
    }
}

fn condition_allows_environment(condition: &Condition, environment: &str) -> bool {
    match condition {
        Condition::Eq { key, value } if key == "environment" => value.as_str() == Some(environment),
        Condition::In { key, values } if key == "environment" => values
            .iter()
            .any(|value| value.as_str() == Some(environment)),
        Condition::All { conditions } | Condition::Any { conditions } => conditions
            .iter()
            .filter(|condition| condition_has_environment_predicate(condition))
            .any(|condition| condition_allows_environment(condition, environment)),
        _ => false,
    }
}

fn validate_framework_site_endpoints(
    nodes: &NodesById<'_>,
    site: &DependencySite,
) -> Result<(), ProtocolError> {
    let source = nodes
        .get(site.source.as_str())
        .expect("base validation requires framework site sources");
    let valid_source = match site.kind.as_str() {
        "renders" => matches!(source.kind.as_str(), "component" | "route"),
        "hydrates" | "client_boundary" | "server_boundary" => source.kind == "component",
        "route_entry" => matches!(
            source.kind.as_str(),
            "file" | "symbol" | "component" | "server_function"
        ),
        "loads" => matches!(source.kind.as_str(), "component" | "route"),
        "parent_route" | "before_load" => source.kind == "route",
        "navigates_to" | "masks_to" => {
            matches!(source.kind.as_str(), "component" | "route" | "symbol")
        }
        "rpc_call" => matches!(source.kind.as_str(), "component" | "route" | "symbol"),
        "client_stub_for" => source.kind == "symbol",
        "handled_by" => matches!(source.kind.as_str(), "route" | "server_function"),
        "uses_middleware" => {
            matches!(
                source.kind.as_str(),
                "route" | "server_function" | "middleware"
            )
        }
        "implemented_by" | "declared_in" => {
            matches!(source.kind.as_str(), "component" | "server_function")
        }
        _ => false,
    };
    if !valid_source {
        return invariant(format!(
            "framework semantic site {} of kind {} has incompatible source {} ({})",
            site.id, site.kind, source.id, source.kind
        ));
    }

    if is_framework_code_link_kind(&site.kind)
        && (site.resolution_status != ResolutionStatus::Resolved
            || site.precision != Precision::Exact)
    {
        return invariant(format!(
            "framework semantic {} site {} must be resolved and exact",
            site.kind, site.id
        ));
    }
    if matches!(
        site.resolution_status,
        ResolutionStatus::External | ResolutionStatus::Unresolved
    ) {
        return Ok(());
    }
    for target_id in &site.target_ids {
        let target = nodes
            .get(target_id.as_str())
            .expect("base validation requires framework site targets");
        let valid_target = match site.kind.as_str() {
            "renders" | "hydrates" | "client_boundary" | "server_boundary" => {
                target.kind == "component"
            }
            "route_entry" | "parent_route" | "navigates_to" | "masks_to" => target.kind == "route",
            "loads" => {
                matches!(target.kind.as_str(), "file" | "symbol" | "server_function")
            }
            "before_load" => {
                matches!(target.kind.as_str(), "symbol" | "server_function")
            }
            "rpc_call" | "client_stub_for" => target.kind == "server_function",
            "handled_by" => target.kind == "symbol",
            "uses_middleware" => target.kind == "middleware",
            "implemented_by" => target.kind == "symbol",
            "declared_in" => target.kind == "file",
            _ => false,
        };
        if !valid_target {
            return invariant(format!(
                "framework semantic site {} of kind {} has incompatible target {} ({})",
                site.id, site.kind, target.id, target.kind
            ));
        }
        if is_framework_code_link_kind(&site.kind) {
            validate_framework_code_link_site(site, source, target)?;
        }
    }
    Ok(())
}

/// Fixed primary occurrence kind of an implemented_by / declared_in site.
fn framework_code_link_occurrence_kind(source: &GraphNode, kind: &str) -> Option<String> {
    let suffix = match kind {
        FRAMEWORK_IMPLEMENTATION_KIND => "implementation",
        FRAMEWORK_DECLARATION_KIND => "declaration",
        _ => return None,
    };
    let framework = source.properties.get("framework").and_then(Value::as_str)?;
    let prefix = match (source.kind.as_str(), framework) {
        ("server_function", "tanstack-start") => "tanstack_start_server_function",
        ("component", "next") => "next_component",
        ("component", "astro") => "astro_component",
        ("component", "tanstack-router" | "tanstack-start") => "tanstack_component",
        _ => return None,
    };
    Some(format!("{prefix}_{suffix}"))
}

/// implemented_by targets the `typescript_definition_id` symbol and exists only
/// when that property is a string; declared_in targets the repository file at
/// `source_path`. Both are anchored at the source declaration.
fn validate_framework_code_link_site(
    site: &DependencySite,
    source: &GraphNode,
    target: &GraphNode,
) -> Result<(), ProtocolError> {
    let fail = |detail: String| {
        invariant::<()>(format!(
            "framework semantic {} site {} {detail}",
            site.kind, site.id
        ))
    };
    let Some(source_path) = source
        .properties
        .get("source_path")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return fail(format!("source {} lacks source_path", source.id));
    };
    if site.kind == FRAMEWORK_IMPLEMENTATION_KIND {
        let Some(Value::String(definition_id)) = source.properties.get("typescript_definition_id")
        else {
            return fail(format!(
                "requires a string typescript_definition_id on source {}",
                source.id
            ));
        };
        if target.kind != "symbol" || &target.id != definition_id {
            return fail(format!(
                "must target typescript_definition_id symbol {definition_id}, found {}",
                target.id
            ));
        }
    } else if target.kind != "file"
        || target.properties.get("path").and_then(Value::as_str) != Some(source_path)
    {
        return fail(format!(
            "must target the declaring file {source_path}, found {}",
            target.id
        ));
    }
    let expected_specifier = if site.kind == FRAMEWORK_DECLARATION_KIND {
        source_path
    } else {
        target.display_name.as_deref().unwrap_or_default()
    };
    if site.specifier != expected_specifier {
        return fail(format!("specifier must be {expected_specifier:?}"));
    }
    let primary = &site.evidence[0];
    let Some(expected_occurrence) = framework_code_link_occurrence_kind(source, &site.kind) else {
        return fail(format!(
            "has no occurrence_kind for {} {}",
            source
                .properties
                .get("framework")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            source.kind
        ));
    };
    if primary
        .properties
        .get("occurrence_kind")
        .and_then(Value::as_str)
        != Some(expected_occurrence.as_str())
    {
        return fail(format!("occurrence_kind must be {expected_occurrence}"));
    }
    if primary.path.as_deref() != Some(source_path) {
        return fail(format!("must be anchored at source_path {source_path}"));
    }
    if let Some(span) = source
        .properties
        .get("source_span")
        .filter(|span| !span.is_null())
    {
        let anchored = [
            ("start_line", primary.start_line),
            ("start_column", primary.start_column),
            ("end_line", primary.end_line),
            ("end_column", primary.end_column),
        ]
        .into_iter()
        .all(|(field, value)| span.get(field).and_then(Value::as_u64) == value.map(u64::from));
        if !anchored {
            return fail("must be anchored at the source source_span".into());
        }
    }
    Ok(())
}

fn validate_framework_edge_contract(
    nodes: &NodesById<'_>,
    site: &DependencySite,
    edge: &GraphEdge,
    edge_evidence: &[Evidence],
) -> Result<(), ProtocolError> {
    let environment = edge
        .environment
        .as_deref()
        .filter(|value| !value.is_empty() && *value != "any")
        .ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "framework semantic edge {} must declare a concrete environment",
                edge.id
            ))
        })?;
    if !condition_allows_environment(&edge.condition, environment) {
        return invariant(format!(
            "framework semantic edge {} environment {environment:?} is not allowed by its condition",
            edge.id
        ));
    }
    if edge_evidence != site.evidence.as_slice() {
        return invariant(format!(
            "framework semantic edge {} evidence must match dependency site {}",
            edge.id, site.id
        ));
    }
    if is_framework_code_link_kind(&edge.kind) {
        let source_environment = nodes
            .get(edge.source.as_str())
            .and_then(|source| source.properties.get("environment"))
            .and_then(Value::as_str);
        if source_environment != Some(environment) {
            return invariant(format!(
                "framework semantic {} edge {} environment {environment:?} must match its source environment",
                edge.kind, edge.id
            ));
        }
    }
    validate_framework_semantic_evidence(
        Owner {
            prefix: "framework semantic edge",
            id: &edge.id,
        },
        &edge.profile_id,
        edge_evidence,
    )?;
    let framework = edge_evidence[0]
        .properties
        .get("framework")
        .and_then(Value::as_str)
        .expect("framework evidence validation requires framework");
    for endpoint_id in [&edge.source, &edge.target] {
        let endpoint = nodes
            .get(endpoint_id.as_str())
            .expect("base validation requires framework edge endpoints");
        if is_framework_semantic_node_kind(&endpoint.kind)
            && !endpoint.properties.contains_key("canonical_identity")
        {
            return invariant(format!(
                "framework semantic edge {} endpoint {} did not opt into the canonical framework identity",
                edge.id, endpoint.id
            ));
        }
        if is_framework_semantic_node_kind(&endpoint.kind)
            && endpoint.properties.get("framework").and_then(Value::as_str) != Some(framework)
        {
            return invariant(format!(
                "framework semantic edge {} endpoint {} belongs to another framework",
                edge.id, endpoint.id
            ));
        }
        if is_framework_semantic_node_kind(&endpoint.kind)
            && endpoint
                .properties
                .get("profile_id")
                .and_then(Value::as_str)
                != Some(edge.profile_id.as_str())
        {
            return invariant(format!(
                "framework semantic edge {} endpoint {} belongs to another profile",
                edge.id, endpoint.id
            ));
        }
    }
    Ok(())
}

fn validate_primary_semantic_evidence(
    owner: impl fmt::Display + Copy,
    evidence: &[Evidence],
) -> Result<&Evidence, ProtocolError> {
    let primary = evidence.first().ok_or_else(|| {
        ProtocolError::Invariant(format!("{owner} must include primary semantic evidence"))
    })?;
    if primary.kind != EvidenceKind::Semantic || !has_complete_span(primary) {
        return invariant(format!(
            "{owner} evidence[0] must be semantic evidence with a complete source span"
        ));
    }
    validate_canonical_relative_path(
        SuffixedOwner {
            owner,
            suffix: "primary evidence path",
        },
        primary
            .path
            .as_deref()
            .expect("complete span includes path"),
    )?;

    if evidence.len() > 2 {
        let mut previous = Vec::new();
        let mut current = Vec::new();
        for (index, item) in evidence[1..].iter().enumerate() {
            current.clear();
            let value = serde_json::to_value(item).expect("Evidence is always serializable");
            write_canonical_json(&value, &mut current)
                .expect("writing canonical JSON to Vec cannot fail");
            if index > 0 && previous > current {
                return invariant(format!(
                    "{owner} supporting evidence must be in canonical JSON order"
                ));
            }
            std::mem::swap(&mut previous, &mut current);
        }
    }
    Ok(primary)
}

fn validate_primary_source_evidence(
    owner: impl fmt::Display + Copy,
    evidence: &[Evidence],
) -> Result<&Evidence, ProtocolError> {
    let primary = evidence.first().ok_or_else(|| {
        ProtocolError::Invariant(format!("{owner} must include primary source evidence"))
    })?;
    if primary.kind != EvidenceKind::Source || !has_complete_span(primary) {
        return invariant(format!(
            "{owner} evidence[0] must be source evidence with a complete source span"
        ));
    }
    validate_canonical_relative_path(
        SuffixedOwner {
            owner,
            suffix: "primary evidence path",
        },
        primary
            .path
            .as_deref()
            .expect("complete span includes path"),
    )?;
    Ok(primary)
}

fn validate_candidate_algorithm(
    owner: impl fmt::Display,
    primary: &Evidence,
) -> Result<(), ProtocolError> {
    if primary
        .properties
        .get("algorithm")
        .and_then(Value::as_str)
        .is_none_or(|algorithm| algorithm.is_empty())
    {
        return invariant(format!(
            "{owner} primary evidence must include a non-empty properties.algorithm"
        ));
    }
    Ok(())
}

fn validate_semantic_resolution(
    owner: impl fmt::Display,
    status: ResolutionStatus,
    precision: Precision,
) -> Result<(), ProtocolError> {
    let valid = match status {
        ResolutionStatus::Resolved => precision == Precision::Exact,
        ResolutionStatus::Candidates => precision == Precision::Overapprox,
        ResolutionStatus::External => matches!(precision, Precision::Exact | Precision::Heuristic),
        ResolutionStatus::Unresolved => precision == Precision::Heuristic,
    };
    if !valid {
        return invariant(format!(
            "{owner} has invalid semantic resolution/precision combination {status:?}/{precision:?}"
        ));
    }
    Ok(())
}

fn validate_canonical_relative_path(
    owner: impl fmt::Display,
    path: &str,
) -> Result<(), ProtocolError> {
    let has_drive_prefix = path.as_bytes().get(1) == Some(&b':');
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || has_drive_prefix
        || path
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        return invariant(format!(
            "{owner} must be a normalized repository-relative path, found {path:?}"
        ));
    }
    Ok(())
}

fn validate_dependency_evidence(
    owner: &str,
    evidence: &[Evidence],
    requires_source_span: bool,
) -> Result<(), ProtocolError> {
    if evidence.is_empty() {
        return invariant(format!("{owner} must include at least one evidence item"));
    }
    validate_evidence(evidence)?;
    if requires_source_span && !evidence.iter().any(has_complete_span) {
        return invariant(format!(
            "{owner} must include at least one evidence item with a complete source span"
        ));
    }
    Ok(())
}

fn has_complete_span(evidence: &Evidence) -> bool {
    evidence.path.is_some()
        && evidence.start_line.is_some()
        && evidence.start_column.is_some()
        && evidence.end_line.is_some()
        && evidence.end_column.is_some()
}

/// `kind=build` also represents generated artifacts discovered by a safe scan.
/// Only evidence carrying supervisor attempt provenance is an opt-in build
/// observation and therefore subject to the stricter build-union contract.
fn is_observed_build_evidence(evidence: &Evidence) -> bool {
    evidence.kind == EvidenceKind::Build && evidence.properties.contains_key("build_run_id")
}

fn primary_evidence_anchor(evidence: &Evidence) -> (&str, &str, &str, u32, u32, u32, u32) {
    (
        &evidence.extractor,
        &evidence.extractor_version,
        evidence
            .path
            .as_deref()
            .expect("primary evidence has a path"),
        evidence
            .start_line
            .expect("primary evidence has a start line"),
        evidence
            .start_column
            .expect("primary evidence has a start column"),
        evidence.end_line.expect("primary evidence has an end line"),
        evidence
            .end_column
            .expect("primary evidence has an end column"),
    )
}

fn validate_diagnostic(diagnostic: &Diagnostic) -> Result<(), ProtocolError> {
    require_non_empty("diagnostic.id", &diagnostic.id)?;
    require_non_empty("diagnostic.code", &diagnostic.code)?;
    require_non_empty("diagnostic.message", &diagnostic.message)?;
    if let Some(profile_id) = &diagnostic.profile_id {
        require_non_empty("diagnostic.profile_id", profile_id)?;
    }
    validate_span(
        "diagnostic",
        diagnostic.path.as_deref(),
        diagnostic.start_line,
        diagnostic.start_column,
        diagnostic.end_line,
        diagnostic.end_column,
    )?;
    validate_evidence(&diagnostic.evidence)
}

fn validate_evidence(evidence: &[Evidence]) -> Result<(), ProtocolError> {
    for item in evidence {
        require_non_empty("evidence.extractor", &item.extractor)?;
        require_non_empty("evidence.extractor_version", &item.extractor_version)?;
        validate_span(
            "evidence",
            item.path.as_deref(),
            item.start_line,
            item.start_column,
            item.end_line,
            item.end_column,
        )?;
    }
    Ok(())
}

fn validate_span(
    owner: &str,
    path: Option<&str>,
    start_line: Option<u32>,
    start_column: Option<u32>,
    end_line: Option<u32>,
    end_column: Option<u32>,
) -> Result<(), ProtocolError> {
    if let Some(path) = path
        && path.is_empty()
    {
        return invariant(format!("{owner}.path must not be empty"));
    }
    let coordinates = [start_line, start_column, end_line, end_column];
    if coordinates.iter().all(Option::is_none) {
        return Ok(());
    }
    if path.is_none() || coordinates.iter().any(Option::is_none) {
        return invariant(format!(
            "{owner} span requires path and all four line/column coordinates"
        ));
    }
    let (start_line, start_column, end_line, end_column) = (
        start_line.expect("checked"),
        start_column.expect("checked"),
        end_line.expect("checked"),
        end_column.expect("checked"),
    );
    if [start_line, start_column, end_line, end_column].contains(&0) {
        return invariant(format!("{owner} span coordinates must be at least 1"));
    }
    if (end_line, end_column) < (start_line, start_column) {
        return invariant(format!(
            "{owner} span end {end_line}:{end_column} precedes start {start_line}:{start_column}"
        ));
    }
    Ok(())
}

fn validate_condition(condition: &Condition) -> Result<(), ProtocolError> {
    match condition {
        Condition::All { conditions } | Condition::Any { conditions } => {
            for child in conditions {
                validate_condition(child)?;
            }
            Ok(())
        }
        Condition::Not { condition } => validate_condition(condition),
        Condition::Eq { key, value } => {
            require_non_empty("condition.key", key)?;
            if !is_condition_primitive(value) {
                return invariant("condition eq value must be a JSON primitive".into());
            }
            Ok(())
        }
        Condition::In { key, values } => {
            require_non_empty("condition.key", key)?;
            if values.iter().any(|value| !is_condition_primitive(value)) {
                return invariant("condition in values must be JSON primitives".into());
            }
            Ok(())
        }
        Condition::Defined { key } => require_non_empty("condition.key", key),
    }
}

fn is_condition_primitive(value: &serde_json::Value) -> bool {
    value.is_null() || value.is_boolean() || value.is_number() || value.is_string()
}

fn require_non_empty(field: &str, value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() {
        return invariant(format!("{field} must not be empty"));
    }
    Ok(())
}

fn is_trivially_canonical_condition(condition: &Condition) -> bool {
    match condition {
        Condition::All { conditions } | Condition::Any { conditions } => conditions.is_empty(),
        Condition::Eq { .. } | Condition::Defined { .. } => true,
        Condition::Not { .. } | Condition::In { .. } => false,
    }
}

fn conditions_equivalent(left: &Condition, right: &Condition) -> bool {
    left == right || left.canonicalized() == right.canonicalized()
}

/// Brings the conditions of an event into the form in which
/// [`ProtocolValidator`] records them.
pub fn normalize_conditions(event: &mut ProtocolEvent) {
    match event {
        ProtocolEvent::EdgeUpsert(event)
            if !is_trivially_canonical_condition(&event.edge.condition) =>
        {
            event.edge.condition = event.edge.condition.canonicalized();
        }
        ProtocolEvent::DependencySite(event)
            if !is_trivially_canonical_condition(&event.site.condition) =>
        {
            event.site.condition = event.site.condition.canonicalized();
        }
        _ => {}
    }
}

fn check_upsert_conflict<T: PartialEq>(
    collection: &BTreeMap<String, T>,
    id: &str,
    value: &T,
    entity: &'static str,
) -> Result<(), ProtocolError> {
    if let Some(existing) = collection.get(id)
        && existing != value
    {
        return Err(ProtocolError::ConflictingUpsert {
            entity,
            id: id.to_owned(),
        });
    }
    Ok(())
}

fn insert_upsert<T: PartialEq>(
    collection: &mut BTreeMap<String, T>,
    id: String,
    value: T,
    entity: &'static str,
) -> Result<(), ProtocolError> {
    if let Some(existing) = collection.get(&id) {
        if existing != &value {
            return Err(ProtocolError::ConflictingUpsert { entity, id });
        }
    } else {
        collection.insert(id, value);
    }
    Ok(())
}

fn check_identity(field: &'static str, expected: &str, found: &str) -> Result<(), ProtocolError> {
    if expected != found {
        return Err(ProtocolError::MetadataChanged {
            field,
            expected: expected.into(),
            found: found.into(),
        });
    }
    Ok(())
}

fn validate_coverage(coverage: &crate::Coverage) -> Result<(), ProtocolError> {
    let classified =
        coverage.resolved + coverage.candidates + coverage.external + coverage.unresolved;
    if classified != coverage.dependency_sites {
        return invariant(format!(
            "coverage dependency_sites={} but classified statuses total {}",
            coverage.dependency_sites, classified
        ));
    }
    if coverage.files_analyzed + coverage.files_skipped != coverage.files_discovered {
        return invariant(format!(
            "coverage files_discovered={} but analyzed+skipped={}",
            coverage.files_discovered,
            coverage.files_analyzed + coverage.files_skipped
        ));
    }
    let unique_completeness: BTreeSet<_> = coverage.completeness.iter().collect();
    if unique_completeness.len() != coverage.completeness.len() {
        return invariant("coverage completeness values must be unique".into());
    }
    Ok(())
}

fn validate_profile_completeness(
    profile: &Profile,
    coverage: &crate::Coverage,
) -> Result<(), ProtocolError> {
    if !coverage
        .completeness
        .contains(&CompletenessLevel::SemanticComplete)
    {
        return Ok(());
    }

    match profile.language.as_str() {
        "rust" => validate_rust_semantic_completeness(profile, coverage),
        "web" | "typescript" | "javascript" => {
            validate_web_semantic_completeness(profile, coverage)
        }
        _ => Ok(()),
    }
}

fn validate_rust_semantic_completeness(
    profile: &Profile,
    coverage: &crate::Coverage,
) -> Result<(), ProtocolError> {
    if !coverage
        .completeness
        .contains(&CompletenessLevel::SyntaxComplete)
    {
        return invariant(format!(
            "Rust semantic-complete profile {} must also report syntax-complete",
            profile.id
        ));
    }
    if coverage
        .reasons
        .iter()
        .any(|reason| reason == "rust-hir-backend-failure")
    {
        return invariant(format!(
            "Rust semantic-complete profile {} cannot report rust-hir-backend-failure",
            profile.id
        ));
    }
    if !coverage.reasons.is_empty() {
        return invariant(format!(
            "Rust semantic-complete profile {} requires no coverage reasons, found {:?}",
            profile.id, coverage.reasons
        ));
    }

    for (field, actual) in [
        ("files_skipped", coverage.files_skipped),
        ("unsupported_syntax", coverage.unsupported_syntax),
        ("candidates", coverage.candidates),
        ("external", coverage.external),
        ("unresolved", coverage.unresolved),
    ] {
        if actual != 0 {
            return invariant(format!(
                "Rust semantic-complete profile {} requires {field}=0, found {actual}",
                profile.id
            ));
        }
    }
    if coverage.project_code_executed {
        return invariant(format!(
            "Rust semantic-complete profile {} requires coverage project_code_executed=false",
            profile.id
        ));
    }

    for (property, expected) in [
        ("analysis", "syntax+hir-imports-types-calls"),
        ("analysis_backend", "static-syntax+rust-analyzer-hir"),
        ("rust_hir_backend", "rust-analyzer-hir"),
        ("rust_hir_status", "import-type-call-graph-emitted"),
        ("rust_hir_project_model", "ready"),
        ("rust_hir_sysroot_status", "attested"),
        ("rust_hir_sysroot_contract_version", "rust-src-data-tree-v1"),
        (
            "rust_hir_sysroot_component_version",
            "1.101.0+rustc.4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25",
        ),
        (
            "rust_hir_sysroot_source_layout",
            "rustup-rust-src-library-v1",
        ),
        ("crate_graph_source", "confined-cargo-metadata"),
        ("cargo_metadata_input", "confined-mirror"),
        ("rust_hir_toolchain_status", "compatible"),
        ("proc_macro_expansion", "disabled"),
        ("build_script_policy", "disabled"),
        ("proc_macro_policy", "disabled"),
    ] {
        let actual = profile.properties.get(property).and_then(Value::as_str);
        if actual != Some(expected) {
            return invariant(format!(
                "Rust semantic-complete profile {} requires properties.{property}={expected:?}, found {actual:?}",
                profile.id
            ));
        }
    }
    validate_verified_rust_toolchain_attestation(profile)?;
    let release_gate = profile
        .properties
        .get("rust_hir_enable_gate")
        .and_then(Value::as_str);
    if release_gate != Some("release-gate-verified") {
        return invariant(format!(
            "Rust semantic-complete profile {} requires properties.rust_hir_enable_gate=\"release-gate-verified\", found {release_gate:?}",
            profile.id
        ));
    }
    let sysroot_file_count = profile
        .properties
        .get("rust_hir_sysroot_file_count")
        .and_then(Value::as_u64);
    if sysroot_file_count.is_none_or(|count| count == 0) {
        return invariant(format!(
            "Rust semantic-complete profile {} requires properties.rust_hir_sysroot_file_count>0, found {sysroot_file_count:?}",
            profile.id
        ));
    }
    let sysroot_crate_count = profile
        .properties
        .get("rust_hir_sysroot_crate_count")
        .and_then(Value::as_u64);
    if sysroot_crate_count != Some(3) {
        return invariant(format!(
            "Rust semantic-complete profile {} requires properties.rust_hir_sysroot_crate_count=3, found {sysroot_crate_count:?}",
            profile.id
        ));
    }
    let external_crate_count = profile
        .properties
        .get("rust_hir_project_external_count")
        .and_then(Value::as_u64);
    if external_crate_count != Some(0) {
        return invariant(format!(
            "Rust semantic-complete profile {} requires properties.rust_hir_project_external_count=0, found {external_crate_count:?}",
            profile.id
        ));
    }
    let semantic_issue_count = profile
        .properties
        .get("rust_hir_semantic_issue_count")
        .and_then(Value::as_u64);
    if semantic_issue_count != Some(0) {
        return invariant(format!(
            "Rust semantic-complete profile {} requires properties.rust_hir_semantic_issue_count=0, found {semantic_issue_count:?}",
            profile.id
        ));
    }
    for property in [
        "project_code_executed",
        "project_toolchain_executed",
        "build_scripts_executed",
        "proc_macros_executed",
    ] {
        let actual = profile.properties.get(property).and_then(Value::as_bool);
        if actual != Some(false) {
            return invariant(format!(
                "Rust semantic-complete profile {} requires properties.{property}=false, found {actual:?}",
                profile.id
            ));
        }
    }
    Ok(())
}

fn validate_verified_rust_toolchain_attestation(profile: &Profile) -> Result<(), ProtocolError> {
    let Some(attestation) = profile
        .properties
        .get("rust_hir_toolchain_attestation")
        .and_then(Value::as_object)
    else {
        return invariant(format!(
            "Rust semantic-complete profile {} requires a verified toolchain attestation",
            profile.id
        ));
    };
    if attestation.get("contract").and_then(Value::as_str)
        != Some("installed-verified-rust-toolchain-v1")
        || attestation.get("status").and_then(Value::as_str) != Some("compatible")
        || !matches!(
            attestation.get("selection").and_then(Value::as_str),
            Some("host-default" | "installed-verified-baseline")
        )
    {
        return invariant(format!(
            "Rust semantic-complete profile {} has an incompatible toolchain attestation header",
            profile.id
        ));
    }
    let identity_matches = |tool: &str, commit: &str| {
        let Some(identity) = attestation.get(tool).and_then(Value::as_object) else {
            return false;
        };
        identity.get("release").and_then(Value::as_str) == Some("1.101.0")
            && identity.get("commit_hash").and_then(Value::as_str) == Some(commit)
            && identity
                .get("host")
                .and_then(Value::as_str)
                .is_some_and(|host| !host.is_empty())
            && identity
                .get("sha256")
                .and_then(Value::as_str)
                .is_some_and(|digest| {
                    digest.len() == "sha256:".len() + 64
                        && digest
                            .strip_prefix("sha256:")
                            .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
                })
    };
    if !identity_matches("rustc", "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25")
        || !identity_matches("cargo", "6b5fa4792519f6f5da5af5cc67d7f00ae8170532")
        || attestation["rustc"]["host"] != attestation["cargo"]["host"]
    {
        return invariant(format!(
            "Rust semantic-complete profile {} has an incompatible rustc/Cargo attestation",
            profile.id
        ));
    }
    Ok(())
}

fn validate_web_semantic_completeness(
    profile: &Profile,
    coverage: &crate::Coverage,
) -> Result<(), ProtocolError> {
    validate_web_framework_semantic_completeness(profile)?;
    if !coverage
        .completeness
        .contains(&CompletenessLevel::SyntaxComplete)
    {
        return invariant(format!(
            "Web semantic-complete profile {} must also report syntax-complete",
            profile.id
        ));
    }
    for (field, actual) in [
        ("files_skipped", coverage.files_skipped),
        ("unsupported_syntax", coverage.unsupported_syntax),
        ("unresolved", coverage.unresolved),
    ] {
        if actual != 0 {
            return invariant(format!(
                "Web semantic-complete profile {} requires {field}=0, found {actual}",
                profile.id
            ));
        }
    }
    if coverage.project_code_executed {
        return invariant(format!(
            "Web semantic-complete profile {} requires coverage project_code_executed=false",
            profile.id
        ));
    }
    if !coverage.reasons.is_empty() {
        return invariant(format!(
            "Web semantic-complete profile {} requires no coverage reasons, found {:?}",
            profile.id, coverage.reasons
        ));
    }

    for (property, expected) in [
        ("bundled_typescript", "true"),
        ("typescript_syntax_compiler", "native-7.0.2"),
        ("typescript_compiler_source", "bundled"),
        ("typescript_compiler_version", "7.0.2"),
        ("typescript_compiler_selection", "bundled-only"),
        ("typescript_compiler_fallback", "fail-closed"),
        (
            "typescript_analysis_mode",
            "semantic-import-type-call-graph",
        ),
        ("typescript_project_local_policy", "metadata-only"),
        ("typescript_project_local_loaded", "false"),
        (
            "typescript_typechecker_status",
            "definition-import-type-call-graph-emitted",
        ),
        ("typescript_project_model_status", "ready"),
        ("typescript_project_model_failure_reason", "none"),
        ("typescript_project_config", "worker-neutral-allowlist"),
        ("typescript_standard_library_source", "bundled"),
        (
            "typescript_semantic_graph_emission",
            "definition-import-type-call-graph-v2",
        ),
        ("typescript_compiler_processes", "1"),
        ("typescript_project_filesystem", "isolated-virtual"),
        ("typescript_definition_graph_status", "ready"),
        ("typescript_semantic_diagnostics", "0"),
        ("typescript_emitted_semantic_diagnostics", "0"),
        ("typescript_semantic_issue_count", "0"),
        ("project_code_executed", "false"),
    ] {
        let actual = profile.properties.get(property).and_then(Value::as_str);
        if actual != Some(expected) {
            return invariant(format!(
                "Web semantic-complete profile {} requires properties.{property}={expected:?}, found {actual:?}",
                profile.id
            ));
        }
    }

    let resolution = profile
        .properties
        .get("typescript_module_resolution")
        .and_then(Value::as_str);
    if !matches!(
        resolution,
        Some("inventory-only" | "inventory-and-confined-declarations")
    ) {
        return invariant(format!(
            "Web semantic-complete profile {} requires confined properties.typescript_module_resolution, found {resolution:?}",
            profile.id
        ));
    }

    let release_gate = profile
        .properties
        .get("typescript_release_gate")
        .and_then(Value::as_str);
    let standard_library_integrity = profile
        .properties
        .get("typescript_standard_library_integrity")
        .and_then(Value::as_str);
    if !matches!(
        (release_gate, standard_library_integrity),
        (
            Some("release-gate-pending"),
            Some("build-produced-pending-core-attestation")
        ) | (
            Some("release-gate-verified"),
            Some("core-attested-whole-tree")
        )
    ) {
        return invariant(format!(
            "Web semantic-complete profile {} requires a matching TypeScript release gate and standard-library integrity, found gate={release_gate:?}, integrity={standard_library_integrity:?}",
            profile.id
        ));
    }
    Ok(())
}

fn validate_web_framework_semantic_completeness(profile: &Profile) -> Result<(), ProtocolError> {
    let tracked = [
        "web_framework_completeness_capability",
        "web_framework_completeness_status",
        "web_framework_completeness_issue_count",
        "web_framework_completeness_ledger",
    ];
    let present = tracked
        .iter()
        .filter(|property| profile.properties.contains_key(**property))
        .count();
    if present == 0 {
        if profile.features.is_empty() {
            return Ok(());
        }
        return invariant(format!(
            "Web semantic-complete framework profile {} omitted its framework completeness ledger",
            profile.id
        ));
    }
    if present != tracked.len() {
        return invariant(format!(
            "Web semantic-complete profile {} has a partial framework completeness declaration",
            profile.id
        ));
    }
    if profile
        .properties
        .get("web_framework_completeness_capability")
        .and_then(Value::as_str)
        != Some("framework-semantic-completeness-v1")
    {
        return invariant(format!(
            "Web semantic-complete profile {} has an unsupported framework completeness capability",
            profile.id
        ));
    }
    let status = profile
        .properties
        .get("web_framework_completeness_status")
        .and_then(Value::as_str);
    let issue_count = profile
        .properties
        .get("web_framework_completeness_issue_count")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<usize>().ok());
    let ledger = profile
        .properties
        .get("web_framework_completeness_ledger")
        .and_then(Value::as_str)
        .and_then(|value| serde_json::from_str::<Vec<Value>>(value).ok())
        .ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "Web semantic-complete profile {} has an invalid framework completeness ledger",
                profile.id
            ))
        })?;
    if profile.features.is_empty() {
        if status != Some("not-detected") || issue_count != Some(0) || !ledger.is_empty() {
            return invariant(format!(
                "Web semantic-complete profile {} without framework features must report an empty not-detected ledger",
                profile.id
            ));
        }
        return Ok(());
    }
    if status != Some("complete") || issue_count != Some(0) {
        return invariant(format!(
            "Web semantic-complete framework profile {} must report complete with zero issues",
            profile.id
        ));
    }
    let expected_frameworks = profile.features.iter().cloned().collect::<BTreeSet<_>>();
    if expected_frameworks.len() != profile.features.len()
        || ledger.len() != expected_frameworks.len()
    {
        return invariant(format!(
            "Web semantic-complete profile {} framework features and ledger cardinality disagree",
            profile.id
        ));
    }
    let mut observed_frameworks = BTreeSet::new();
    let mut previous = None::<String>;
    for entry in ledger {
        let object = entry.as_object().ok_or_else(|| {
            ProtocolError::Invariant(format!(
                "Web semantic-complete profile {} has a non-object framework ledger entry",
                profile.id
            ))
        })?;
        let framework = object
            .get("framework")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ProtocolError::Invariant(format!(
                    "Web semantic-complete profile {} has a framework ledger entry without a name",
                    profile.id
                ))
            })?;
        if previous.as_deref().is_some_and(|value| value >= framework) {
            return invariant(format!(
                "Web semantic-complete profile {} framework ledger is not strictly sorted",
                profile.id
            ));
        }
        previous = Some(framework.to_owned());
        if object.get("status").and_then(Value::as_str) != Some("complete")
            || object
                .get("reasons")
                .and_then(Value::as_array)
                .is_none_or(|reasons| !reasons.is_empty())
        {
            return invariant(format!(
                "Web semantic-complete profile {} has an incomplete framework ledger entry for {framework}",
                profile.id
            ));
        }
        let capabilities = |field: &str| {
            object
                .get(field)
                .and_then(Value::as_array)
                .and_then(|values| values.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        };
        let required = capabilities("required_capabilities");
        let emitted = capabilities("emitted_capabilities");
        let framework_capability = match framework {
            "next" => "next-route-component-boundary-v1",
            "astro" => "astro-component-render-hydration-v1",
            "tanstack-router" => "tanstack-router-typed-route-v1",
            "tanstack-start" => "tanstack-start-rpc-middleware-v1",
            _ => {
                return invariant(format!(
                    "Web semantic-complete profile {} named unsupported framework {framework}",
                    profile.id
                ));
            }
        };
        let expected_capabilities = BTreeSet::from([
            "framework-semantic-graph-v1",
            framework_capability,
            "typescript-definition-import-type-call-graph-v2",
        ]);
        let required_set = required
            .as_ref()
            .map(|values| values.iter().copied().collect::<BTreeSet<_>>());
        if required != emitted
            || required_set.as_ref() != Some(&expected_capabilities)
            || required_set
                .as_ref()
                .is_none_or(|values| values.len() != required.as_ref().map_or(0, Vec::len))
            || required
                .as_ref()
                .is_none_or(|values| !values.windows(2).all(|pair| pair[0] < pair[1]))
        {
            return invariant(format!(
                "Web semantic-complete profile {} did not emit every required capability for {framework}",
                profile.id
            ));
        }
        observed_frameworks.insert(framework.to_owned());
    }
    if observed_frameworks != expected_frameworks {
        return invariant(format!(
            "Web semantic-complete profile {} framework features and ledger names disagree",
            profile.id
        ));
    }
    Ok(())
}

fn validate_profile_coverage(
    profile_id: &str,
    coverage: &crate::Coverage,
    sites: &BTreeMap<String, DependencySite>,
) -> Result<(), ProtocolError> {
    if coverage.profiles != 1 {
        return invariant(format!(
            "profile {profile_id} coverage must report profiles=1, found {}",
            coverage.profiles
        ));
    }
    let profile_sites: Vec<_> = sites
        .values()
        .filter(|site| site.profile_id == profile_id)
        .collect();
    validate_site_counts(
        &format!("profile {profile_id}"),
        coverage,
        profile_sites.into_iter(),
    )
}

fn validate_aggregate_profile_coverage(
    aggregate: &crate::Coverage,
    profiles: &BTreeMap<String, crate::Coverage>,
) -> Result<(), ProtocolError> {
    let Some(first) = profiles.values().next() else {
        return Ok(());
    };

    let mut expected_completeness: BTreeSet<_> = first.completeness.iter().copied().collect();
    for profile in profiles.values().skip(1) {
        expected_completeness.retain(|level| profile.completeness.contains(level));
    }
    let aggregate_completeness: BTreeSet<_> = aggregate.completeness.iter().copied().collect();
    if aggregate_completeness != expected_completeness {
        return invariant(format!(
            "scan completeness {aggregate_completeness:?} does not equal the profile intersection {expected_completeness:?}"
        ));
    }

    let maximums = [
        (
            "files_discovered",
            aggregate.files_discovered,
            profiles
                .values()
                .map(|profile| profile.files_discovered)
                .max()
                .unwrap_or_default(),
        ),
        (
            "files_analyzed",
            aggregate.files_analyzed,
            profiles
                .values()
                .map(|profile| profile.files_analyzed)
                .max()
                .unwrap_or_default(),
        ),
        (
            "files_skipped",
            aggregate.files_skipped,
            profiles
                .values()
                .map(|profile| profile.files_skipped)
                .max()
                .unwrap_or_default(),
        ),
        (
            "unsupported_syntax",
            aggregate.unsupported_syntax,
            profiles
                .values()
                .map(|profile| profile.unsupported_syntax)
                .max()
                .unwrap_or_default(),
        ),
    ];
    for (field, reported, minimum) in maximums {
        if reported < minimum {
            return invariant(format!(
                "scan coverage {field}={reported}, below the profile maximum {minimum}"
            ));
        }
    }

    if profiles
        .values()
        .any(|profile| profile.project_code_executed)
        && !aggregate.project_code_executed
    {
        return invariant(
            "scan coverage hides project code execution reported by a profile".into(),
        );
    }

    let blocking_reason = "rust-hir-backend-failure";
    let is_blocked = |reasons: &[String]| reasons.iter().any(|reason| reason == blocking_reason);
    if profiles
        .values()
        .any(|profile| is_blocked(&profile.reasons))
        && !is_blocked(&aggregate.reasons)
    {
        return invariant(format!(
            "scan coverage omits blocking profile reason {blocking_reason}"
        ));
    }
    Ok(())
}

fn validate_scan_coverage(
    coverage: &crate::Coverage,
    profiles: &BTreeMap<String, Profile>,
    sites: &BTreeMap<String, DependencySite>,
    events: &[ProtocolEvent],
) -> Result<(), ProtocolError> {
    if coverage.profiles != profiles.len() as u64 {
        return invariant(format!(
            "scan coverage profiles={} but {} profiles were declared",
            coverage.profiles,
            profiles.len()
        ));
    }
    validate_site_counts("scan", coverage, sites.values())?;

    let files: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            ProtocolEvent::FileCompleted(completed) => Some(completed),
            _ => None,
        })
        .collect();
    let files_skipped = files.iter().filter(|file| file.skipped).count() as u64;
    let emitted_sites: u64 = files.iter().map(|file| file.emitted_sites).sum();
    if coverage.files_discovered != files.len() as u64 {
        return invariant(format!(
            "scan coverage files_discovered={} but {} file_completed events were emitted",
            coverage.files_discovered,
            files.len()
        ));
    }
    if coverage.files_skipped != files_skipped {
        return invariant(format!(
            "scan coverage files_skipped={} but {} file_completed events are skipped",
            coverage.files_skipped, files_skipped
        ));
    }
    // Some adapters emit package/manifest sites whose coverage is accounted at
    // profile scope rather than by a source-file completion event.
    if emitted_sites > coverage.dependency_sites {
        return invariant(format!(
            "file coverage emitted_sites total {} exceeds scan coverage's {} dependency sites",
            emitted_sites, coverage.dependency_sites
        ));
    }
    Ok(())
}

fn validate_site_counts<'a>(
    scope: &str,
    coverage: &crate::Coverage,
    sites: impl Iterator<Item = &'a DependencySite>,
) -> Result<(), ProtocolError> {
    let mut total = 0_u64;
    let mut resolved = 0_u64;
    let mut candidates = 0_u64;
    let mut external = 0_u64;
    let mut unresolved = 0_u64;
    for site in sites {
        total += 1;
        match site.resolution_status {
            ResolutionStatus::Resolved => resolved += 1,
            ResolutionStatus::Candidates => candidates += 1,
            ResolutionStatus::External => external += 1,
            ResolutionStatus::Unresolved => unresolved += 1,
        }
    }
    let actual = (total, resolved, candidates, external, unresolved);
    let reported = (
        coverage.dependency_sites,
        coverage.resolved,
        coverage.candidates,
        coverage.external,
        coverage.unresolved,
    );
    if actual != reported {
        return invariant(format!(
            "{scope} coverage site counts {:?} do not match emitted counts {:?}",
            reported, actual
        ));
    }
    Ok(())
}

fn invariant<T>(message: String) -> Result<T, ProtocolError> {
    Err(ProtocolError::Invariant(message))
}

#[cfg(test)]
mod tests {
    use super::{
        EdgeEvidence, ProtocolError, ProtocolValidator, SOURCE_BATCH_CONTRACT_VERSION, SourceSpan,
        semantic_definition_relation_id_digest, semantic_edge_id_digest, semantic_site_id_digest,
        validate_semantic_maps,
    };
    use crate::{
        CommonFields, Condition, DependencySite, Evidence, EvidenceKind, GraphEdge, GraphNode,
        NodeUpsert, PROTOCOL_VERSION, Phase, Precision, Profile, ProtocolEvent, ResolutionStatus,
        ScanStarted, stable_id::format_stable_id, stable_id_from_value,
    };
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    fn common(seq: u64) -> CommonFields {
        CommonFields {
            protocol_version: PROTOCOL_VERSION.to_owned(),
            scan_id: "scan-unit".to_owned(),
            adapter: "unit".to_owned(),
            adapter_version: "0.1.0".to_owned(),
            seq,
        }
    }

    fn span_evidence(kind: EvidenceKind, path: &str) -> Evidence {
        Evidence {
            kind,
            extractor: "test-extractor".to_owned(),
            extractor_version: "0.1.0".to_owned(),
            path: Some(path.to_owned()),
            start_line: Some(1),
            start_column: Some(1),
            end_line: Some(1),
            end_column: Some(10),
            detail: None,
            properties: BTreeMap::new(),
        }
    }

    fn malformed_source_batch_profile(id: &str, missing_field: Option<&str>) -> Profile {
        let mut properties = BTreeMap::new();
        properties.insert(
            "analysis_unit_contract".to_owned(),
            Value::String(SOURCE_BATCH_CONTRACT_VERSION.to_owned()),
        );
        if missing_field != Some("analysis_base_profile_id") {
            properties.insert(
                "analysis_base_profile_id".to_owned(),
                Value::String("web:default".to_owned()),
            );
        }
        if missing_field != Some("analysis_unit_id") {
            properties.insert(
                "analysis_unit_id".to_owned(),
                Value::String(format!("unit-{id}")),
            );
        }
        if missing_field != Some("analysis_stage") {
            properties.insert(
                "analysis_stage".to_owned(),
                Value::String("semantic".to_owned()),
            );
        }
        if missing_field != Some("analysis_logical_profile_id") {
            properties.insert(
                "analysis_logical_profile_id".to_owned(),
                Value::String("profile:sha256:0000".to_owned()),
            );
        }
        Profile {
            id: id.to_owned(),
            language: "typescript".to_owned(),
            toolchain: None,
            command: None,
            target: None,
            features: Vec::new(),
            environment: BTreeMap::new(),
            source_revision: None,
            properties,
        }
    }

    #[test]
    fn streaming_semantic_id_digests_match_value_stable_ids() {
        let conditions = [
            Condition::default(),
            Condition::Eq {
                key: "environment".to_owned(),
                value: json!("client"),
            },
            Condition::All {
                conditions: vec![
                    Condition::Eq {
                        key: "z".to_owned(),
                        value: json!("2"),
                    },
                    Condition::In {
                        key: "os".to_owned(),
                        values: vec![json!("windows"), json!("linux"), json!("linux")],
                    },
                ],
            },
        ];

        let span = SourceSpan {
            start_line: 12,
            start_column: 4,
            end_line: 15,
            end_column: 28,
        };
        let path = "src/日本語/file\"name\\a.ts";
        let profile = "profile:sha256:abcd";
        let source = "symbol:sha256:1111";
        let target = "symbol:sha256:2222";
        let site_id = "site:sha256:3333";

        let edge_digest = semantic_edge_id_digest("calls", site_id, target);
        let expected_edge = stable_id_from_value(
            "edge",
            &json!({
                "kind": "calls",
                "site_id": site_id,
                "target": target,
            }),
        );
        assert_eq!(format_stable_id("edge", &edge_digest), expected_edge);

        for condition in &conditions {
            let rel_digest = semantic_definition_relation_id_digest(
                condition, "declares", path, profile, source, span, target,
            );
            let expected_rel = stable_id_from_value(
                "edge",
                &json!({
                    "condition": condition.canonicalized(),
                    "kind": "declares",
                    "path": path,
                    "profile_id": profile,
                    "source": source,
                    "span": {
                        "end_column": span.end_column,
                        "end_line": span.end_line,
                        "start_column": span.start_column,
                        "start_line": span.start_line,
                    },
                    "target": target,
                }),
            );
            assert_eq!(format_stable_id("edge", &rel_digest), expected_rel);

            let site_digest =
                semantic_site_id_digest(condition, "call", path, profile, source, span);
            let expected_site = stable_id_from_value(
                "site",
                &json!({
                    "condition": condition.canonicalized(),
                    "kind": "call",
                    "path": path,
                    "profile_id": profile,
                    "source": source,
                    "span": {
                        "end_column": span.end_column,
                        "end_line": span.end_line,
                        "start_column": span.start_column,
                        "start_line": span.start_line,
                    }
                }),
            );
            assert_eq!(format_stable_id("site", &site_digest), expected_site);
        }
    }

    #[test]
    fn validator_caches_canonical_root_and_validated_paths_while_rejecting_escapes() {
        let root = tempfile::tempdir().expect("tempdir must succeed");
        let outside = tempfile::tempdir().expect("tempdir must succeed");
        std::fs::create_dir_all(root.path().join("src")).expect("create src dir");
        std::fs::write(root.path().join("src/lib.rs"), "pub fn a() {}\n").expect("write lib.rs");

        let mut validator = ProtocolValidator::new();
        validator
            .push(ProtocolEvent::ScanStarted(ScanStarted {
                common: common(1),
                root: root.path().to_string_lossy().into_owned(),
                project_code_executed: false,
                safe_mode: true,
            }))
            .expect("scan_started must validate");

        let expected_canonical_root = root.path().canonicalize().expect("root canonicalizes");
        assert_eq!(
            validator.canonical_root.as_deref(),
            Some(expected_canonical_root.as_path())
        );
        assert!(validator.validated_paths.is_empty());

        validator
            .validate_path("src/lib.rs")
            .expect("in-root relative path must validate");
        assert_eq!(validator.validated_paths.len(), 1);
        assert!(validator.validated_paths.contains("src/lib.rs"));

        // Repeated validation hits the per-stream memoized set without growing it.
        validator
            .validate_path("src/lib.rs")
            .expect("memoized path must validate");
        assert_eq!(validator.validated_paths.len(), 1);

        // Lexical parent traversal is rejected and never cached.
        let err = validator
            .validate_path("../outside.rs")
            .expect_err("parent traversal must fail");
        let ProtocolError::UnsafePath { path, .. } = err else {
            panic!("expected UnsafePath for parent traversal, got {err:?}");
        };
        assert_eq!(path, "../outside.rs");
        assert!(!validator.validated_paths.contains("../outside.rs"));

        // Absolute path outside root is rejected and never cached.
        let outside_abs = outside
            .path()
            .join("secret.rs")
            .to_string_lossy()
            .into_owned();
        let err = validator
            .validate_path(&outside_abs)
            .expect_err("absolute outside path must fail");
        let ProtocolError::UnsafePath { path, .. } = err else {
            panic!("expected UnsafePath for outside absolute path, got {err:?}");
        };
        assert_eq!(path, outside_abs);
        assert!(!validator.validated_paths.contains(&outside_abs));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            symlink(outside.path(), root.path().join("escape_dir")).expect("create escape symlink");
            symlink(
                root.path().join("src/lib.rs"),
                root.path().join("src/in_root_link.rs"),
            )
            .expect("create in-root symlink");

            let err = validator
                .validate_path("escape_dir/missing.rs")
                .expect_err("escaping symlink must fail");
            let ProtocolError::UnsafePath {
                path,
                root: err_root,
            } = err
            else {
                panic!("expected UnsafePath for escaping symlink, got {err:?}");
            };
            assert_eq!(path, "escape_dir/missing.rs");
            assert_eq!(err_root, expected_canonical_root.display().to_string());
            assert!(!validator.validated_paths.contains("escape_dir/missing.rs"));

            validator
                .validate_path("src/in_root_link.rs")
                .expect("in-root symlink must validate");
            assert!(validator.validated_paths.contains("src/in_root_link.rs"));
            assert_eq!(validator.validated_paths.len(), 2);
        }
    }

    #[test]
    fn lazy_semantic_profile_id_memoization_preserves_first_encounter_error_order() {
        let mut profiles = BTreeMap::new();
        // Profile "p-unused" is malformed but referenced by no edge or site.
        profiles.insert(
            "p-unused".to_owned(),
            malformed_source_batch_profile("p-unused", Some("analysis_base_profile_id")),
        );
        // Profile "p-a" is missing analysis_unit_id.
        profiles.insert(
            "p-a".to_owned(),
            malformed_source_batch_profile("p-a", Some("analysis_unit_id")),
        );
        // Profile "p-b" is missing analysis_stage.
        profiles.insert(
            "p-b".to_owned(),
            malformed_source_batch_profile("p-b", Some("analysis_stage")),
        );

        let nodes = BTreeMap::new();
        let sites = BTreeMap::new();

        // With no edges/sites touching malformed profiles, lazy validation succeeds.
        let empty_edges = BTreeMap::new();
        validate_semantic_maps(
            &profiles,
            &nodes,
            &empty_edges,
            &sites,
            EdgeEvidence::Required,
            None,
        )
        .expect("unused malformed profile must not fail lazy validation");

        // Edge "e1" uses "p-b" (missing analysis_stage) and edge "e2" uses "p-a"
        // (missing analysis_unit_id). Because edges iterate in BTreeMap key order
        // ("e1" before "e2"), "p-b" must fail first — even though "p-a" < "p-b"
        // in the profiles map!
        let mut edges = BTreeMap::new();
        edges.insert(
            "e1".to_owned(),
            GraphEdge {
                id: "e1".to_owned(),
                source: "n1".to_owned(),
                target: "n2".to_owned(),
                kind: "imports".to_owned(),
                site_id: None,
                phase: Phase::Source,
                environment: None,
                profile_id: "p-b".to_owned(),
                condition: Condition::default(),
                resolution_status: ResolutionStatus::Resolved,
                precision: Precision::Exact,
                generated: false,
                evidence: vec![span_evidence(EvidenceKind::Source, "src/a.ts")],
            },
        );
        edges.insert(
            "e2".to_owned(),
            GraphEdge {
                id: "e2".to_owned(),
                source: "n1".to_owned(),
                target: "n2".to_owned(),
                kind: "imports".to_owned(),
                site_id: None,
                phase: Phase::Source,
                environment: None,
                profile_id: "p-a".to_owned(),
                condition: Condition::default(),
                resolution_status: ResolutionStatus::Resolved,
                precision: Precision::Exact,
                generated: false,
                evidence: vec![span_evidence(EvidenceKind::Source, "src/b.ts")],
            },
        );

        let error = validate_semantic_maps(
            &profiles,
            &nodes,
            &edges,
            &sites,
            EdgeEvidence::Required,
            None,
        )
        .expect_err("first encountered malformed profile must fail");
        let ProtocolError::Invariant(message) = error else {
            panic!("expected Invariant error, got {error:?}");
        };
        assert_eq!(message, "source-batch profile p-b omitted analysis_stage");

        // A source-fallback edge linked to a source type_use site skips
        // `semantic_identity_profile_id` and must NOT trigger "p-b" before "e2" hits "p-a".
        let mut fallback_sites = BTreeMap::new();
        fallback_sites.insert(
            "s-fallback".to_owned(),
            DependencySite {
                id: "s-fallback".to_owned(),
                source: "n1".to_owned(),
                kind: "type_use".to_owned(),
                specifier: "Foo".to_owned(),
                resolution_status: ResolutionStatus::Unresolved,
                target_ids: vec!["n-unknown".to_owned()],
                profile_id: "p-b".to_owned(),
                condition: Condition::default(),
                precision: Precision::Heuristic,
                reason: Some("fallback".to_owned()),
                evidence: vec![span_evidence(EvidenceKind::Source, "src/a.ts")],
            },
        );
        let fallback_edge = edges.get_mut("e1").expect("e1 exists");
        fallback_edge.kind = "type_uses".to_owned();
        fallback_edge.site_id = Some("s-fallback".to_owned());
        fallback_edge.resolution_status = ResolutionStatus::Unresolved;
        fallback_edge.precision = Precision::Heuristic;

        let error = validate_semantic_maps(
            &profiles,
            &nodes,
            &edges,
            &fallback_sites,
            EdgeEvidence::Required,
            None,
        )
        .expect_err("e2 should encounter p-a before fallback site encounters p-b");
        let ProtocolError::Invariant(message) = error else {
            panic!("expected Invariant error, got {error:?}");
        };
        assert_eq!(message, "source-batch profile p-a omitted analysis_unit_id");
    }

    #[test]
    fn without_graph_event_retention_moves_upserts_and_rejects_conflicts_before_observe() {
        let mut validator = ProtocolValidator::new().without_graph_event_retention();
        let mut observed_seqs = Vec::new();
        validator
            .push_observed(
                ProtocolEvent::ScanStarted(ScanStarted {
                    common: common(1),
                    root: "/repo".to_owned(),
                    project_code_executed: false,
                    safe_mode: true,
                }),
                |event| observed_seqs.push(event.common().seq),
            )
            .expect("scan_started");

        let node = GraphNode {
            id: "file:1".to_owned(),
            kind: "file".to_owned(),
            locator: "src/lib.rs".to_owned(),
            display_name: None,
            properties: BTreeMap::new(),
        };
        validator
            .push_observed(
                ProtocolEvent::NodeUpsert(NodeUpsert {
                    common: common(2),
                    node: node.clone(),
                }),
                |event| observed_seqs.push(event.common().seq),
            )
            .expect("first node upsert");
        // Identical duplicate upsert is accepted and observed.
        validator
            .push_observed(
                ProtocolEvent::NodeUpsert(NodeUpsert {
                    common: common(3),
                    node: node.clone(),
                }),
                |event| observed_seqs.push(event.common().seq),
            )
            .expect("identical duplicate node upsert");

        // Conflicting upsert is rejected and must NOT invoke observe.
        let mut conflicting = node;
        conflicting.locator = "src/other.rs".to_owned();
        let error = validator
            .push_observed(
                ProtocolEvent::NodeUpsert(NodeUpsert {
                    common: common(4),
                    node: conflicting,
                }),
                |event| observed_seqs.push(event.common().seq),
            )
            .expect_err("conflicting node upsert must fail");
        let ProtocolError::ConflictingUpsert { entity, id } = error else {
            panic!("expected ConflictingUpsert, got {error:?}");
        };
        assert_eq!(entity, "node");
        assert_eq!(id, "file:1");
        assert_eq!(observed_seqs, vec![1, 2, 3]);
        assert_eq!(validator.validated_events().len(), 1);
        assert_eq!(
            validator
                .nodes
                .get("file:1")
                .expect("accepted node must be stored")
                .locator,
            "src/lib.rs"
        );
    }

    #[test]
    fn a_site_indexed_by_another_id_is_checked_against_the_edges_of_its_own() {
        let nodes = ["src", "t1", "t2"].map(|id| {
            let node = GraphNode {
                id: id.to_owned(),
                kind: "file".to_owned(),
                locator: format!("src/{id}.ts"),
                display_name: None,
                properties: BTreeMap::new(),
            };
            (id.to_owned(), node)
        });
        let nodes = BTreeMap::from(nodes);
        let indexed_site = |key: &str, id: &str, target: &str| {
            let site = DependencySite {
                id: id.to_owned(),
                source: "src".to_owned(),
                kind: "import".to_owned(),
                specifier: "./dep".to_owned(),
                resolution_status: ResolutionStatus::Resolved,
                target_ids: vec![target.to_owned()],
                profile_id: "p1".to_owned(),
                condition: Condition::default(),
                precision: Precision::Exact,
                reason: None,
                evidence: vec![span_evidence(EvidenceKind::Source, "src/src.ts")],
            };
            (key.to_owned(), site)
        };
        let edge = |id: &str, site: &str, target: &str, evidence: Vec<Evidence>| {
            let edge = GraphEdge {
                id: id.to_owned(),
                source: "src".to_owned(),
                target: target.to_owned(),
                kind: "imports".to_owned(),
                site_id: Some(site.to_owned()),
                phase: Phase::Source,
                environment: None,
                profile_id: "p1".to_owned(),
                condition: Condition::default(),
                resolution_status: ResolutionStatus::Resolved,
                precision: Precision::Exact,
                generated: false,
                evidence,
            };
            (id.to_owned(), edge)
        };

        let shared = Vec::new;
        let own = || vec![span_evidence(EvidenceKind::Source, "src/src.ts")];
        let validate_shared = super::validate_semantic_graph_maps_with_shared_site_evidence;
        let validate_own = super::validate_semantic_graph_maps;
        let sites = BTreeMap::from([indexed_site("s1", "s2", "t1")]);
        let of_s1 = |evidence| BTreeMap::from([edge("e1", "s1", "t1", evidence)]);
        let swapped = BTreeMap::from([
            indexed_site("s1", "s2", "t2"),
            indexed_site("s2", "s1", "t1"),
        ]);
        let of_both = |evidence: &dyn Fn() -> Vec<Evidence>| {
            BTreeMap::from([
                edge("e1", "s1", "t1", evidence()),
                edge("e2", "s2", "t2", evidence()),
            ])
        };
        for (single, both) in [
            (
                validate_shared(&nodes, &of_s1(shared()), &sites),
                validate_shared(&nodes, &of_both(&shared), &swapped),
            ),
            (
                validate_own(&nodes, &of_s1(own()), &sites),
                validate_own(&nodes, &of_both(&own), &swapped),
            ),
        ] {
            let message = single.expect_err("no edge names s2").to_string();
            assert!(
                message.contains("dependency site s2 has 1 targets but 0 edges"),
                "{message}"
            );
            both.expect("each site has the edge that names its own ID");
        }
    }

    #[test]
    fn site_edge_maps_handles_zero_single_multi_target_and_shared_evidence() {
        use super::{EntityValidation, validate_site_edge_maps};

        let mut nodes = BTreeMap::new();
        for id in ["src", "t1", "t2", "t3"] {
            nodes.insert(
                id.to_owned(),
                GraphNode {
                    id: id.to_owned(),
                    kind: "file".to_owned(),
                    locator: format!("src/{id}.ts"),
                    display_name: None,
                    properties: BTreeMap::new(),
                },
            );
        }

        let make_site = |targets: Vec<&str>, status: ResolutionStatus, precision: Precision| {
            let mut sites = BTreeMap::new();
            sites.insert(
                "s1".to_owned(),
                DependencySite {
                    id: "s1".to_owned(),
                    source: "src".to_owned(),
                    kind: "import".to_owned(),
                    specifier: "./dep".to_owned(),
                    resolution_status: status,
                    target_ids: targets.into_iter().map(str::to_owned).collect(),
                    profile_id: "p1".to_owned(),
                    condition: Condition::default(),
                    precision,
                    reason: None,
                    evidence: vec![span_evidence(EvidenceKind::Source, "src/src.ts")],
                },
            );
            sites
        };
        let make_edge = |id: &str,
                         target: &str,
                         status: ResolutionStatus,
                         precision: Precision,
                         omit_evidence: bool| GraphEdge {
            id: id.to_owned(),
            source: "src".to_owned(),
            target: target.to_owned(),
            kind: "imports".to_owned(),
            site_id: Some("s1".to_owned()),
            phase: Phase::Source,
            environment: None,
            profile_id: "p1".to_owned(),
            condition: Condition::default(),
            resolution_status: status,
            precision,
            generated: false,
            evidence: if omit_evidence {
                Vec::new()
            } else {
                vec![span_evidence(EvidenceKind::Source, "src/src.ts")]
            },
        };

        // 0-target candidate site fails explicitly.
        let empty_edges = BTreeMap::new();
        let sites_zero = make_site(vec![], ResolutionStatus::Candidates, Precision::Overapprox);
        let err = validate_site_edge_maps(
            &nodes,
            &empty_edges,
            &sites_zero,
            EdgeEvidence::Required,
            EntityValidation::Full,
        )
        .expect_err("0-target candidate site must fail");
        let ProtocolError::Invariant(msg) = err else {
            panic!("expected Invariant, got {err:?}");
        };
        assert_eq!(
            msg,
            "candidate dependency site s1 must have at least one target"
        );

        // 1-target resolved site with shared site evidence validates cleanly.
        let sites_one = make_site(vec!["t1"], ResolutionStatus::Resolved, Precision::Exact);
        let mut edges_one = BTreeMap::new();
        edges_one.insert(
            "e1".to_owned(),
            make_edge(
                "e1",
                "t1",
                ResolutionStatus::Resolved,
                Precision::Exact,
                true,
            ),
        );
        let index = validate_site_edge_maps(
            &nodes,
            &edges_one,
            &sites_one,
            EdgeEvidence::SharedWithSite,
            EntityValidation::Full,
        )
        .expect("shared-evidence single-target site must validate");
        assert_eq!(index.get("s1").expect("s1 indexed").len(), 1);

        // 1-target mismatch fails with target-set error.
        let mut edges_wrong = BTreeMap::new();
        edges_wrong.insert(
            "e1".to_owned(),
            make_edge(
                "e1",
                "t2",
                ResolutionStatus::Resolved,
                Precision::Exact,
                false,
            ),
        );
        let err = validate_site_edge_maps(
            &nodes,
            &edges_wrong,
            &sites_one,
            EdgeEvidence::Required,
            EntityValidation::Full,
        )
        .expect_err("mismatched 1-target edge must fail");
        let ProtocolError::Invariant(msg) = err else {
            panic!("expected Invariant, got {err:?}");
        };
        assert_eq!(
            msg,
            "dependency site s1 target set does not match its edge target set"
        );

        // Multi-target candidate site: duplicate targets rejected.
        let sites_dup = make_site(
            vec!["t1", "t1"],
            ResolutionStatus::Candidates,
            Precision::Overapprox,
        );
        let err = validate_site_edge_maps(
            &nodes,
            &empty_edges,
            &sites_dup,
            EdgeEvidence::Required,
            EntityValidation::Full,
        )
        .expect_err("duplicate targets must fail");
        let ProtocolError::Invariant(msg) = err else {
            panic!("expected Invariant, got {err:?}");
        };
        assert_eq!(msg, "dependency site s1 contains duplicate targets");

        // Multi-target candidate site: valid 2 targets & mismatched edge targets.
        let sites_two = make_site(
            vec!["t2", "t1"],
            ResolutionStatus::Candidates,
            Precision::Overapprox,
        );
        let mut edges_two = BTreeMap::new();
        edges_two.insert(
            "e1".to_owned(),
            make_edge(
                "e1",
                "t1",
                ResolutionStatus::Candidates,
                Precision::Overapprox,
                false,
            ),
        );
        edges_two.insert(
            "e2".to_owned(),
            make_edge(
                "e2",
                "t2",
                ResolutionStatus::Candidates,
                Precision::Overapprox,
                false,
            ),
        );
        let index = validate_site_edge_maps(
            &nodes,
            &edges_two,
            &sites_two,
            EdgeEvidence::Required,
            EntityValidation::Full,
        )
        .expect("matching multi-target candidate site must validate");
        assert_eq!(index.get("s1").expect("s1 indexed").len(), 2);

        edges_two.get_mut("e2").expect("e2 exists").target = "t3".to_owned();
        let err = validate_site_edge_maps(
            &nodes,
            &edges_two,
            &sites_two,
            EdgeEvidence::Required,
            EntityValidation::Full,
        )
        .expect_err("mismatched multi-target edge set must fail");
        let ProtocolError::Invariant(msg) = err else {
            panic!("expected Invariant, got {err:?}");
        };
        assert_eq!(
            msg,
            "dependency site s1 target set does not match its edge target set"
        );
    }
}
