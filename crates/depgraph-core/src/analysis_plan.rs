//! Static discovery and planning for resumable repository analysis.
//!
//! This module is deliberately limited to reading the repository inventory
//! and manifest files.  It does not run package managers, compilers, build
//! scripts, or project code.  The resulting plan is the hand-off between
//! discovery and the execution/checkpoint layers.

pub(crate) use depgraph_store::web_import_package_name;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fs::{self, File},
    io::Read,
    path::{Component, Path},
};

use anyhow::{Context, Result, bail};
use depgraph_protocol::{canonical_json, stable_id_from_value};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{config::Config, repository_inventory::build_repository_file_inventory};

#[cfg(test)]
mod import_tests;
mod pnpm_workspace;
mod web_imports;
mod web_project_files;
mod web_resolution;
mod workspace_globs;

use pnpm_workspace::{PnpmPackages, pnpm_packages};
use workspace_globs::{
    UNREAD_WORKSPACE, workspace_globs, workspace_includes, workspace_may_include,
};

pub const ANALYSIS_PLAN_CONTRACT_VERSION: &str = "depgraph-analysis-plan-v1";
pub const ANALYSIS_UNIT_WORKER_CONTRACT_VERSION: &str = "depgraph-analysis-unit-v1";
pub const REPOSITORY_ROOT: &str = ".";

const MAX_PLAN_UNITS: usize = 100_000;
const MAX_PLAN_EDGES: usize = 500_000;
const MAX_PLAN_PATH_CHARS: usize = 4_096;
const MAX_PLAN_STRING_CHARS: usize = 4_096;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_IMPORTS_PER_FILE: usize = 4_096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisAdapter {
    Rust,
    Go,
    Web,
}

impl AnalysisAdapter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Web => "web",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisUnitRole {
    Executable,
    Context,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisUnitKind {
    RepositoryAdapter,
    RustWorkspace,
    RustPackage,
    GoWorkspace,
    GoModule,
    GoPackage,
    WebWorkspace,
    WebProject,
}

impl AnalysisUnitKind {
    const fn scope(self) -> AnalysisScope {
        match self {
            Self::RepositoryAdapter => AnalysisScope::Repository,
            Self::RustWorkspace | Self::GoWorkspace | Self::WebWorkspace => {
                AnalysisScope::Workspace
            }
            Self::RustPackage | Self::GoPackage => AnalysisScope::Package,
            Self::GoModule => AnalysisScope::Module,
            Self::WebProject => AnalysisScope::Project,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisScope {
    Repository,
    Workspace,
    Module,
    Project,
    Package,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisDependencyKind {
    WorkspaceMember,
    LocalPath,
    ManifestDependency,
    SourceImport,
    Context,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisDependencyResolution {
    Resolved,
    External,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisDependencyReference {
    pub target_unit_id: Option<String>,
    pub specifier: String,
    pub kind: AnalysisDependencyKind,
    pub resolution: AnalysisDependencyResolution,
    pub evidence_path: Option<String>,
}

impl AnalysisDependencyReference {
    fn sort_key(
        &self,
    ) -> (
        &str,
        &str,
        AnalysisDependencyKind,
        AnalysisDependencyResolution,
    ) {
        (
            self.target_unit_id.as_deref().unwrap_or(""),
            self.specifier.as_str(),
            self.kind,
            self.resolution,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisProfileScope {
    pub definition_ids: Vec<String>,
    pub scoped_ids: Vec<String>,
    pub fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisInputFingerprints {
    pub source_fingerprint: String,
    pub manifest_fingerprint: String,
    pub config_fingerprint: String,
    pub profile_fingerprint: String,
    pub analyzer_fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisPlanInput {
    pub profile_ids: Vec<String>,
    pub analyzer_fingerprint: String,
}

impl AnalysisPlanInput {
    pub fn new<I, P, A>(profile_ids: I, analyzer_fingerprint: A) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<String>,
        A: Into<String>,
    {
        Self {
            profile_ids: profile_ids.into_iter().map(Into::into).collect(),
            analyzer_fingerprint: analyzer_fingerprint.into(),
        }
    }

    fn canonicalized(&self) -> Result<Self> {
        let mut profile_ids = self.profile_ids.clone();
        for profile_id in &profile_ids {
            validate_bounded_string("analysis profile id", profile_id, MAX_PLAN_STRING_CHARS)?;
        }
        profile_ids.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        profile_ids.dedup();
        validate_bounded_string(
            "analysis analyzer fingerprint",
            &self.analyzer_fingerprint,
            MAX_PLAN_STRING_CHARS,
        )?;
        Ok(Self {
            profile_ids,
            analyzer_fingerprint: self.analyzer_fingerprint.clone(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisUnit {
    pub id: String,
    pub adapter: AnalysisAdapter,
    pub role: AnalysisUnitRole,
    pub kind: AnalysisUnitKind,
    pub locator: String,
    pub unit_root: String,
    pub manifest_paths: Vec<String>,
    pub source_paths: Vec<String>,
    pub config_paths: Vec<String>,
    pub profile_scope: AnalysisProfileScope,
    pub source_fingerprint: String,
    pub manifest_fingerprint: String,
    pub config_fingerprint: String,
    pub profile_fingerprint: String,
    pub analyzer_fingerprint: String,
    pub dependency_fingerprint: String,
    pub input_fingerprint: String,
    pub dependency_ids: Vec<String>,
    pub dependent_ids: Vec<String>,
    pub dependency_references: Vec<AnalysisDependencyReference>,
    pub unknown_dependencies: bool,
    /// Web only: what a checkpoint key holds instead of `input_fingerprint`
    /// when it binds the installed declarations and lockfile facts its worker
    /// read as separate key fields.  Derived; never serialized and never part
    /// of plan equality.  Absent on a deserialized plan.
    #[serde(skip)]
    pub witness_neutral: Derived<Option<WitnessNeutralInput>>,
    /// The parts of `input_fingerprint` by input kind (`sources`,
    /// `manifests`, `configs`, `lockfiles`, `profile`,
    /// `analyzer`, `dependencies`), so a checkpoint miss can name which kind
    /// changed.  Derived like `witness_neutral_input_fingerprint`.
    #[serde(skip)]
    pub checkpoint_parts: Derived<BTreeMap<String, String>>,
}

#[derive(Clone, Debug)]
pub struct WitnessNeutralInput {
    /// `input_fingerprint` recomputed without the installed declarations and
    /// with every Web lockfile's content replaced by a constant.
    pub input_fingerprint: String,
    /// The digest of every installed declaration, for a key whose run's
    /// `node_modules` probes are unknown.
    pub declarations: String,
}

/// A derived value that does not participate in plan identity.
#[derive(Clone, Debug, Default)]
pub struct Derived<T>(pub T);

impl<T> PartialEq for Derived<T> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<T> Eq for Derived<T> {}

/// Lockfiles the Web worker reads only into its lockfile fact maps
/// (`lockInstances`, pnpm importer resolutions and lockfile issues), which
/// the worker's read witness covers. Only pnpm is listed for now; the bytes
/// of every other lockfile, Plug'n'Play files included, stay part of every
/// key.
pub(crate) const WEB_WITNESSED_LOCKFILES: [&str; 1] = ["pnpm-lock.yaml"];

/// Lockfiles a Web unit's rerun reasons name `lockfiles`, witnessed or not.
const WEB_LOCKFILES: [&str; 6] = [
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "package-lock.json",
    "npm-shrinkwrap.json",
];

/// `pnpm-lock.<branch>.yaml`, which pnpm writes with `gitBranchLockfile: true`.
pub(crate) fn is_pnpm_branch_lockfile(name: &str) -> bool {
    name.strip_prefix("pnpm-lock.")
        .and_then(|rest| rest.strip_suffix(".yaml"))
        .is_some_and(|branch| !branch.is_empty())
}

pub(crate) fn is_web_lockfile(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    WEB_LOCKFILES.contains(&name) || is_pnpm_branch_lockfile(name)
}

/// Lockfiles and TypeScript configs that the Web worker interprets for every
/// package below them. The worker accepts these names as metadata that a unit
/// owns from outside its root.
pub(crate) fn is_web_shared_metadata(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    is_web_lockfile(path) || name == ".pnp.data.json" || is_typescript_config(path)
}

pub(crate) fn is_typescript_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    let mut parts = stem.split('.');
    matches!(parts.next(), Some("tsconfig" | "jsconfig")) && parts.all(|part| !part.is_empty())
}

pub(crate) fn is_web_witnessed_lockfile(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    WEB_WITNESSED_LOCKFILES.contains(&name)
}

impl AnalysisUnit {
    pub fn is_executable(&self) -> bool {
        self.role == AnalysisUnitRole::Executable
    }

    pub fn source_scope(&self) -> AnalysisScope {
        self.kind.scope()
    }

    pub fn unit_id(&self) -> &str {
        &self.id
    }

    pub fn input_digest(&self) -> &str {
        &self.input_fingerprint
    }

    pub fn dependencies(&self) -> &[String] {
        &self.dependency_ids
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisDependencyGroup {
    pub id: String,
    pub unit_ids: Vec<String>,
    pub outgoing_group_ids: Vec<String>,
    pub cyclic: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisPlanLimitation {
    StaticDiscoveryOnly,
    PackageManagersNotExecuted,
    ProjectCodeNotExecuted,
    DynamicDependenciesMayBeUnknown,
    RustUsesWholeAdapterFallback,
    ProfilesReplicatedPerUnitUntilWorkerNegotiation,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisPlan {
    pub contract_version: String,
    pub repository_root: String,
    pub repository_identity: String,
    pub inventory_digest: String,
    pub fingerprints: AnalysisInputFingerprints,
    pub input_fingerprint: String,
    pub plan_id: String,
    pub input_digest: String,
    pub units: Vec<AnalysisUnit>,
    pub dependency_groups: Vec<AnalysisDependencyGroup>,
    pub limitations: Vec<AnalysisPlanLimitation>,
}

impl AnalysisPlan {
    pub fn canonicalize(&self) -> Result<Self> {
        canonicalize_plan(self.clone(), false)
    }

    pub fn digest(&self) -> Result<String> {
        let canonical = self.canonicalize()?;
        Ok(sha256_digest(canonical_json(&serde_json::to_value(
            canonical,
        )?)))
    }

    pub fn executable_units(&self) -> Vec<&AnalysisUnit> {
        self.units
            .iter()
            .filter(|unit| unit.is_executable())
            .collect()
    }

    pub fn unit(&self, id: &str) -> Option<&AnalysisUnit> {
        self.units.iter().find(|unit| unit.id == id)
    }

    pub fn input_digest(&self) -> &str {
        &self.input_digest
    }

    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }

    pub fn invalidation_from(&self, previous: &AnalysisPlan) -> Result<AnalysisInvalidationPlan> {
        let current = self.canonicalize()?;
        let previous = previous.canonicalize()?;
        if current.contract_version != previous.contract_version {
            bail!("cannot compare analysis plans from different contracts");
        }
        if current.repository_identity != previous.repository_identity {
            bail!("cannot compare analysis plans from different repository identities");
        }

        let current_by_id = current
            .units
            .iter()
            .map(|unit| (unit.id.as_str(), unit))
            .collect::<BTreeMap<_, _>>();
        let previous_by_id = previous
            .units
            .iter()
            .map(|unit| (unit.id.as_str(), unit))
            .collect::<BTreeMap<_, _>>();
        let mut reasons = BTreeMap::<String, BTreeSet<AnalysisInvalidationReason>>::new();
        let mut seeds = BTreeSet::new();

        for unit in &current.units {
            let Some(old) = previous_by_id.get(unit.id.as_str()) else {
                reasons
                    .entry(unit.id.clone())
                    .or_default()
                    .insert(AnalysisInvalidationReason::Added);
                seeds.insert(unit.id.clone());
                continue;
            };
            let mut direct = BTreeSet::new();
            if unit.source_fingerprint != old.source_fingerprint {
                direct.insert(AnalysisInvalidationReason::SourceChanged);
            }
            if unit.manifest_fingerprint != old.manifest_fingerprint {
                direct.insert(AnalysisInvalidationReason::ManifestChanged);
            }
            if unit.config_fingerprint != old.config_fingerprint {
                direct.insert(AnalysisInvalidationReason::ConfigChanged);
            }
            if unit.profile_fingerprint != old.profile_fingerprint {
                direct.insert(AnalysisInvalidationReason::ProfileChanged);
            }
            if unit.analyzer_fingerprint != old.analyzer_fingerprint {
                direct.insert(AnalysisInvalidationReason::AnalyzerChanged);
            }
            if unit.dependency_references != old.dependency_references
                || unit.dependency_ids != old.dependency_ids
            {
                direct.insert(AnalysisInvalidationReason::DependencyChanged);
            }
            if unit.unknown_dependencies || old.unknown_dependencies {
                direct.insert(AnalysisInvalidationReason::UnknownDependency);
            }
            if !direct.is_empty() {
                reasons.entry(unit.id.clone()).or_default().extend(direct);
                seeds.insert(unit.id.clone());
            }
        }

        let removed_ids = previous_by_id
            .keys()
            .filter(|id| !current_by_id.contains_key(**id))
            .map(|id| (*id).to_owned())
            .collect::<BTreeSet<_>>();
        seeds.extend(removed_ids.iter().cloned());

        let mut changed_adapters = current
            .units
            .iter()
            .filter(|unit| seeds.contains(&unit.id))
            .map(|unit| unit.adapter)
            .collect::<BTreeSet<_>>();
        changed_adapters.extend(
            previous
                .units
                .iter()
                .filter(|unit| seeds.contains(&unit.id))
                .map(|unit| unit.adapter),
        );
        for unit in &current.units {
            if unit.unknown_dependencies && changed_adapters.contains(&unit.adapter) {
                reasons
                    .entry(unit.id.clone())
                    .or_default()
                    .insert(AnalysisInvalidationReason::UnknownDependency);
                seeds.insert(unit.id.clone());
            }
        }

        let mut current_dependents = BTreeMap::<String, Vec<String>>::new();
        for unit in &current.units {
            for dependency_id in input_dependency_ids(unit) {
                current_dependents
                    .entry(dependency_id.clone())
                    .or_default()
                    .push(unit.id.clone());
            }
        }
        for dependents in current_dependents.values_mut() {
            dependents.sort();
            dependents.dedup();
        }

        let mut queue = VecDeque::from_iter(seeds.iter().cloned());
        let mut visited = seeds;
        while let Some(changed_id) = queue.pop_front() {
            for dependent_id in current_dependents.get(&changed_id).into_iter().flatten() {
                let entry = reasons.entry(dependent_id.clone()).or_default();
                if entry.insert(AnalysisInvalidationReason::DependencyChanged)
                    && visited.insert(dependent_id.clone())
                {
                    queue.push_back(dependent_id.clone());
                }
            }
        }
        for removed in &removed_ids {
            for old_unit in &previous.units {
                if input_dependency_ids(old_unit).any(|id| id == removed)
                    && let Some(current_unit) = current_by_id.get(old_unit.id.as_str())
                {
                    let entry = reasons.entry(current_unit.id.clone()).or_default();
                    if entry.insert(AnalysisInvalidationReason::DependencyChanged)
                        && visited.insert(current_unit.id.clone())
                    {
                        queue.push_back(current_unit.id.clone());
                    }
                }
            }
        }
        while let Some(changed_id) = queue.pop_front() {
            for dependent_id in current_dependents.get(&changed_id).into_iter().flatten() {
                let entry = reasons.entry(dependent_id.clone()).or_default();
                if entry.insert(AnalysisInvalidationReason::DependencyChanged)
                    && visited.insert(dependent_id.clone())
                {
                    queue.push_back(dependent_id.clone());
                }
            }
        }

        let entries = reasons
            .into_iter()
            .map(|(unit_id, reasons)| AnalysisInvalidationEntry {
                unit_id,
                reasons: reasons.into_iter().collect(),
            })
            .collect::<Vec<_>>();
        Ok(AnalysisInvalidationPlan {
            contract_version: ANALYSIS_PLAN_CONTRACT_VERSION.to_owned(),
            previous_plan_digest: previous.digest()?,
            current_plan_digest: current.digest()?,
            invalidated_unit_ids: entries.iter().map(|entry| entry.unit_id.clone()).collect(),
            removed_unit_ids: removed_ids.into_iter().collect(),
            entries,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisInvalidationReason {
    Added,
    Removed,
    SourceChanged,
    ManifestChanged,
    ConfigChanged,
    ProfileChanged,
    AnalyzerChanged,
    DependencyChanged,
    UnknownDependency,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisInvalidationEntry {
    pub unit_id: String,
    pub reasons: Vec<AnalysisInvalidationReason>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisInvalidationPlan {
    pub contract_version: String,
    pub previous_plan_digest: String,
    pub current_plan_digest: String,
    pub invalidated_unit_ids: Vec<String>,
    pub removed_unit_ids: Vec<String>,
    pub entries: Vec<AnalysisInvalidationEntry>,
}

/// Discover a plan rooted at root.
///
/// The invocation path and Store path are deliberately absent from the plan.
/// The existing repository inventory excludes generated state such as the
/// depgraph state directory, and a Store/checkpoint write must never invalidate
/// source analysis. The config and input are the complete non-filesystem inputs.
pub fn discover_analysis_plan(
    root: &Path,
    config: &Config,
    input: &AnalysisPlanInput,
) -> Result<AnalysisPlan> {
    discover_analysis_plan_with_exclusions(root, config, input, &BTreeSet::new(), None)
}

fn discover_analysis_plan_with_exclusions(
    root: &Path,
    config: &Config,
    input: &AnalysisPlanInput,
    excluded_paths: &BTreeSet<String>,
    preflight: Option<&crate::cache::PreflightInventorySnapshot>,
) -> Result<AnalysisPlan> {
    let canonical_root = root
        .canonicalize()
        .context("analysis plan repository root is unavailable")?;
    if !canonical_root.is_dir() {
        bail!("analysis plan repository root must be a directory");
    }
    let input = input.canonicalized()?;
    let owned_inventory;
    let inventory_paths: &[String] = match preflight {
        Some(snapshot) => &snapshot.paths,
        None => {
            owned_inventory = build_repository_file_inventory(&canonical_root)?;
            &owned_inventory.paths
        }
    };
    let mut files = BTreeMap::<String, FileKind>::new();
    for path in inventory_paths {
        if excluded_paths.contains(path) {
            continue;
        }
        let kind = classify_file(path);
        if kind != FileKind::Other {
            files.insert(path.clone(), kind);
        }
    }
    let mut digests = BTreeMap::new();
    let mut read_buffer = Vec::new();
    for path in files.keys() {
        let digest = if let Some(witness) = preflight
            .and_then(|snapshot| snapshot.files.get(path))
            .filter(|witness| !witness.is_symlink)
        {
            format!("sha256:{}", hex::encode(witness.sha256))
        } else {
            if read_buffer.is_empty() {
                read_buffer.resize(64 * 1024, 0);
            }
            hash_repository_file(&canonical_root, path, &mut read_buffer)?
        };
        digests.insert(path.clone(), digest);
    }

    let manifest_paths = files
        .iter()
        .filter(|(_, kind)| kind.is_manifest())
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    // Every YAML file is among `files`.
    let parsed = parse_manifests(&canonical_root, &manifest_paths, |file| {
        files.contains_key(file)
    })?;
    let mut units = build_drafts(&files, &parsed)
        .into_iter()
        .map(UnitDraft::into_unit)
        .collect::<Vec<_>>();
    if units.len() > MAX_PLAN_UNITS {
        bail!("analysis plan exceeds its closed unit limit");
    }
    attach_active_go_workspace_manifests(&mut units, &parsed);
    let web_scopes = attach_web_workspace_manifests(&mut units, &parsed, &files);
    let active_go_workspace_member_ids = active_go_workspace_member_ids(&units, &parsed);

    let manifest_to_package_id = units
        .iter()
        .filter(|unit| unit.kind == AnalysisUnitKind::RustPackage)
        .flat_map(|unit| {
            unit.manifest_paths
                .iter()
                .map(|path| (path.clone(), unit.id.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let manifest_to_go_module_id = units
        .iter()
        .filter(|unit| unit.kind == AnalysisUnitKind::GoModule)
        .flat_map(|unit| {
            unit.manifest_paths
                .iter()
                .filter(|path| path.ends_with("go.mod"))
                .map(|path| (path.clone(), unit.id.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let go_replacements_by_module = go_replacements_by_module(&parsed, &manifest_to_go_module_id);
    let web_name_to_project_ids = web_name_index(&units, &web_scopes);
    let web_resolution = WebResolutionContext {
        scopes: &web_scopes,
        name_index: &web_name_to_project_ids,
    };
    let package_root_index = package_root_index(&units);

    let mut references = units
        .iter()
        .map(|unit| (unit.id.clone(), Vec::new()))
        .collect::<BTreeMap<String, Vec<AnalysisDependencyReference>>>();
    for manifest in &parsed {
        let Some(owner_id) = find_manifest_owner(manifest, &units) else {
            continue;
        };
        let go_resolution = GoResolutionContext {
            replacements: go_replacements_by_module
                .get(&owner_id)
                .map(Vec::as_slice)
                .unwrap_or_default(),
            active_workspace_member_ids: active_go_workspace_member_ids.as_ref(),
        };
        for raw in &manifest.dependencies {
            references
                .entry(owner_id.clone())
                .or_default()
                .push(resolve_manifest_dependency(
                    raw,
                    manifest,
                    &units,
                    &manifest_to_package_id,
                    &manifest_to_go_module_id,
                    &web_resolution,
                    &go_resolution,
                ));
        }
        for member in &manifest.workspace_members {
            if manifest.adapter == AnalysisAdapter::Web {
                continue;
            }
            let Some(workspace_owner_id) = find_workspace_owner(manifest, &units) else {
                continue;
            };
            references
                .entry(workspace_owner_id)
                .or_default()
                .push(resolve_workspace_member(
                    member,
                    manifest,
                    &units,
                    &manifest_to_package_id,
                    &manifest_to_go_module_id,
                ));
        }
    }
    add_context_edges(&units, &web_scopes, &mut references);
    add_web_workspace_members(&units, &web_scopes, &mut references);
    add_static_source_imports(
        &canonical_root,
        &files,
        &mut units,
        &package_root_index,
        &mut references,
        &SourceImportPlanContext {
            go_replacements: &go_replacements_by_module,
            active_go_workspace: active_go_workspace_member_ids.as_ref(),
            web: &web_resolution,
        },
    )?;
    if parsed.iter().any(|manifest| {
        manifest.adapter == AnalysisAdapter::Go
            && manifest.workspace
            && manifest.path == "go.work"
            && go_workspace_has_nonportable_paths(manifest)
    }) {
        add_unknown_go_workspace_dependencies(&units, &mut references);
    }

    let source_paths = files
        .iter()
        .filter(|(_, kind)| kind.is_source())
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let config_paths = files
        .iter()
        .filter(|(_, kind)| kind.is_config())
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let declarations = match preflight {
        Some(snapshot) => snapshot.declarations.clone(),
        None => crate::web_declarations::fingerprint(&canonical_root, files.keys())?,
    };
    let (fingerprints, input_fingerprint) = global_fingerprints(
        &files,
        &digests,
        config,
        &input,
        &source_paths,
        &manifest_paths,
        &config_paths,
    )?;
    // The same derivation without declarations and over lock-masked digests:
    // a Web checkpoint key binds what its worker read of both instead.
    let neutral = {
        let masked = digests
            .iter()
            .map(|(path, digest)| {
                let digest = if is_web_witnessed_lockfile(path) {
                    sha256_digest("depgraph-web-lockfile-bound-by-read-witness-v1")
                } else {
                    digest.clone()
                };
                (path.clone(), digest)
            })
            .collect::<BTreeMap<_, _>>();
        let mut neutral_units = units.clone();
        finalize_units(
            &mut neutral_units,
            references.clone(),
            &files,
            &masked,
            &input,
            &fingerprints,
            None,
        )?;
        neutral_units
            .into_iter()
            .map(|unit| {
                let dependencies = unit.checkpoint_parts.0.get("dependencies").cloned();
                (unit.id, (unit.input_fingerprint, dependencies))
            })
            .collect::<BTreeMap<_, _>>()
    };
    finalize_units(
        &mut units,
        references,
        &files,
        &digests,
        &input,
        &fingerprints,
        Some(&declarations),
    )?;
    for unit in &mut units {
        if unit.adapter == AnalysisAdapter::Web
            && let Some((input, dependencies)) = neutral.get(&unit.id)
        {
            unit.witness_neutral = Derived(Some(WitnessNeutralInput {
                input_fingerprint: input.clone(),
                declarations: declarations.clone(),
            }));
            // A dependency's lockfile bytes are not a dependency change.
            if let Some(dependencies) = dependencies {
                unit.checkpoint_parts
                    .0
                    .insert("dependencies".into(), dependencies.clone());
            }
        }
    }
    let input_fingerprint = sha256_digest(canonical_json(
        &json!({ "inventory": input_fingerprint, "external_declarations": declarations }),
    ));
    let dependency_groups = dependency_groups(&units)?;
    let mut limitations = BTreeSet::from([
        AnalysisPlanLimitation::StaticDiscoveryOnly,
        AnalysisPlanLimitation::PackageManagersNotExecuted,
        AnalysisPlanLimitation::ProjectCodeNotExecuted,
        AnalysisPlanLimitation::DynamicDependenciesMayBeUnknown,
        AnalysisPlanLimitation::ProfilesReplicatedPerUnitUntilWorkerNegotiation,
    ]);
    if units
        .iter()
        .any(|unit| unit.adapter == AnalysisAdapter::Rust && unit.is_executable())
    {
        limitations.insert(AnalysisPlanLimitation::RustUsesWholeAdapterFallback);
    }
    let inventory_digest = inventory_digest(&files);
    let repository_identity = repository_identity(&canonical_root);
    let plan = AnalysisPlan {
        contract_version: ANALYSIS_PLAN_CONTRACT_VERSION.to_owned(),
        repository_root: REPOSITORY_ROOT.to_owned(),
        repository_identity,
        inventory_digest,
        fingerprints,
        input_fingerprint,
        plan_id: String::new(),
        input_digest: String::new(),
        units,
        dependency_groups,
        limitations: limitations.into_iter().collect(),
    };
    let mut plan = plan;
    plan.input_digest = plan.input_fingerprint.clone();
    plan.units.sort_by(|left, right| left.id.cmp(&right.id));
    plan.dependency_groups
        .sort_by(|left, right| left.id.cmp(&right.id));
    plan.limitations.sort();
    canonicalize_plan(plan, true)
}

/// Compatibility convenience for the scheduler. The store path is accepted
/// as an invocation binding but intentionally excluded from planning input.
pub fn plan_analysis_units(
    root: &Path,
    config: &Config,
    store_path: Option<&Path>,
) -> Result<AnalysisPlan> {
    plan_analysis_units_with_preflight(root, config, store_path, None)
}

pub(crate) fn plan_analysis_units_with_preflight(
    root: &Path,
    config: &Config,
    store_path: Option<&Path>,
    preflight: Option<&crate::cache::PreflightInventorySnapshot>,
) -> Result<AnalysisPlan> {
    let canonical_root = root
        .canonicalize()
        .context("analysis plan repository root is unavailable")?;
    if !canonical_root.is_dir() {
        bail!("analysis plan repository root must be a directory");
    }
    let excluded_paths = store_exclusion_paths(&canonical_root, store_path);
    discover_analysis_plan_with_exclusions(
        root,
        config,
        &AnalysisPlanInput::new(std::iter::empty::<String>(), "depgraph-analysis-plan-v1"),
        &excluded_paths,
        preflight,
    )
}

fn store_exclusion_paths(root: &Path, store_path: Option<&Path>) -> BTreeSet<String> {
    let Some(store_path) = store_path else {
        return BTreeSet::new();
    };
    let candidate = if store_path.is_absolute() {
        store_path.to_path_buf()
    } else {
        root.join(store_path)
    };
    let mut relative_paths = BTreeSet::new();
    for candidate in [
        candidate.clone(),
        fs::canonicalize(&candidate).unwrap_or(candidate),
    ] {
        if let Some(relative) = lexical_repository_path(root, &candidate) {
            relative_paths.insert(relative);
        }
    }
    let mut excluded = BTreeSet::new();
    for relative in relative_paths {
        excluded.insert(relative.clone());
        excluded.insert(format!("{relative}-wal"));
        excluded.insert(format!("{relative}-shm"));
    }
    excluded
}

fn lexical_repository_path(root: &Path, candidate: &Path) -> Option<String> {
    let relative = candidate.strip_prefix(root).ok()?;
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(value) => components.push(value.to_str()?.to_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                components.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if components.is_empty() {
        Some(REPOSITORY_ROOT.to_owned())
    } else {
        Some(components.join("/"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileKind {
    Other,
    RustSource,
    GoSource,
    WebSource,
    CargoManifest,
    GoManifest,
    GoWorkspace,
    WebManifest,
    WebWorkspace,
    Config,
}

impl FileKind {
    const fn is_source(self) -> bool {
        matches!(self, Self::RustSource | Self::GoSource | Self::WebSource)
    }

    const fn is_manifest(self) -> bool {
        matches!(
            self,
            Self::CargoManifest
                | Self::GoManifest
                | Self::GoWorkspace
                | Self::WebManifest
                | Self::WebWorkspace
        )
    }

    const fn is_config(self) -> bool {
        matches!(self, Self::Config)
    }

    const fn adapter(self) -> Option<AnalysisAdapter> {
        match self {
            Self::RustSource | Self::CargoManifest => Some(AnalysisAdapter::Rust),
            Self::GoSource | Self::GoManifest | Self::GoWorkspace => Some(AnalysisAdapter::Go),
            Self::WebSource | Self::WebManifest | Self::WebWorkspace => Some(AnalysisAdapter::Web),
            Self::Other | Self::Config => None,
        }
    }
}

fn classify_file(path: &str) -> FileKind {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name {
        "Cargo.toml" => FileKind::CargoManifest,
        "go.mod" => FileKind::GoManifest,
        "go.work" => FileKind::GoWorkspace,
        "package.json" => FileKind::WebManifest,
        "pnpm-workspace.yaml" | "pnpm-workspace.yml" => FileKind::WebWorkspace,
        ".depgraph.toml" | ".npmrc" | ".pnpmfile.cjs" | ".pnpmfile.js" | "package.json5"
        | ".pnp.cjs" | ".pnp.data.json" | ".yarnrc" | ".yarnrc.yml" | ".yarnrc.yaml" | "go.sum"
        | "go.work.sum" | "Cargo.lock" | "tsconfig.json" | "jsconfig.json" | "lerna.json"
        | "nx.json" | "project.json" | "rush.json" | "turbo.json" | "workspace.json"
        | "wrangler.toml" => FileKind::Config,
        _ if name.starts_with("tsconfig.")
            || name.starts_with("jsconfig.")
            || is_web_lockfile(name) =>
        {
            FileKind::Config
        }
        _ if name.starts_with("next.config.")
            || name.starts_with("astro.config.")
            || name.starts_with("vite.config.")
            || name.starts_with("tanstack.config.")
            || name.starts_with("router.config.")
            || name.starts_with("webpack.config.")
            || name.starts_with("rollup.config.")
            || name.starts_with("svelte.config.")
            || name.starts_with("nuxt.config.")
            || name.starts_with("remix.config.")
            || name.starts_with("postcss.config.")
            || name.starts_with("tailwind.config.")
            || name.starts_with("babel.config.")
            || name.starts_with(".babelrc")
            || name == "app.config.ts"
            || name == "app.config.js" =>
        {
            FileKind::Config
        }
        _ if path.ends_with(".json")
            || path.ends_with(".jsonc")
            || path.ends_with(".yaml")
            || path.ends_with(".yml")
            || path.ends_with(".css")
            || path.ends_with(".scss")
            || path.ends_with(".sass")
            || path.ends_with(".less")
            || path.ends_with(".styl") =>
        {
            FileKind::Config
        }
        _ if path.ends_with(".rs") => FileKind::RustSource,
        _ if path.ends_with(".go") => FileKind::GoSource,
        _ if has_suffix(path, &WEB_SOURCE_SUFFIXES) => FileKind::WebSource,
        _ => FileKind::Other,
    }
}

/// Returns whether a path classified for a particular language is relevant to
/// that adapter's input context. Unclassified files and shared configuration
/// remain eligible for the existing ownership rules, while source and
/// manifest files belonging to another adapter must not invalidate this one.
pub(crate) fn path_belongs_to_adapter(path: &str, adapter: AnalysisAdapter) -> bool {
    classify_file(path)
        .adapter()
        .is_none_or(|path_adapter| path_adapter == adapter)
}

pub(crate) fn source_path_belongs_to_adapter(path: &str, adapter: AnalysisAdapter) -> bool {
    let kind = classify_file(path);
    kind.is_source() && kind.adapter() == Some(adapter)
}

#[derive(Clone, Debug)]
struct RawDependency {
    specifier: String,
    version: Option<String>,
    kind: AnalysisDependencyKind,
    local_path: Option<String>,
    /// The package that a Web `workspace:` declaration names, for example `lib`
    /// in `workspace:lib@*`. A path comes first when a package is there.
    workspace_name: Option<String>,
    evidence_path: String,
    external_hint: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GoReplacement {
    old_module: String,
    old_version: Option<String>,
    new_module: Option<String>,
    new_version: Option<String>,
    local_path: Option<String>,
    evidence_path: String,
}

type GoReplacementSortKey<'a> = (
    &'a str,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    &'a str,
);

struct GoResolutionContext<'a> {
    replacements: &'a [GoReplacement],
    active_workspace_member_ids: Option<&'a BTreeSet<String>>,
}

struct GoImportResolutionContext<'a> {
    replacements: &'a [GoReplacement],
    active_workspace_member_ids: Option<&'a BTreeSet<String>>,
    source_unit_id: &'a str,
}

struct WebResolutionContext<'a> {
    scopes: &'a BTreeMap<String, String>,
    name_index: &'a BTreeMap<(String, String), Vec<String>>,
}

struct SourceImportPlanContext<'a> {
    go_replacements: &'a BTreeMap<String, Vec<GoReplacement>>,
    active_go_workspace: Option<&'a BTreeSet<String>>,
    web: &'a WebResolutionContext<'a>,
}

#[derive(Clone, Debug)]
struct ParsedManifest {
    path: String,
    adapter: AnalysisAdapter,
    locator: String,
    dependencies: Vec<RawDependency>,
    go_replacements: Vec<GoReplacement>,
    workspace_members: Vec<String>,
    /// The files besides `path` that `workspace_members` comes from.
    included_paths: Vec<String>,
    workspace: bool,
}

#[derive(Clone, Debug)]
struct UnitDraft {
    adapter: AnalysisAdapter,
    role: AnalysisUnitRole,
    kind: AnalysisUnitKind,
    locator: String,
    unit_root: String,
    manifest_paths: Vec<String>,
}

impl UnitDraft {
    fn into_unit(self) -> AnalysisUnit {
        let id = analysis_unit_id(self.adapter, self.kind, &self.unit_root, &self.locator);
        AnalysisUnit {
            id,
            adapter: self.adapter,
            role: self.role,
            kind: self.kind,
            locator: self.locator,
            unit_root: self.unit_root,
            manifest_paths: self.manifest_paths,
            source_paths: Vec::new(),
            config_paths: Vec::new(),
            profile_scope: AnalysisProfileScope {
                definition_ids: Vec::new(),
                scoped_ids: Vec::new(),
                fingerprint: sha256_digest("uninitialized-profile-scope"),
            },
            source_fingerprint: sha256_digest("uninitialized-source-fingerprint"),
            manifest_fingerprint: sha256_digest("uninitialized-manifest-fingerprint"),
            config_fingerprint: sha256_digest("uninitialized-config-fingerprint"),
            profile_fingerprint: sha256_digest("uninitialized-profile-fingerprint"),
            analyzer_fingerprint: sha256_digest("uninitialized-analyzer-fingerprint"),
            dependency_fingerprint: sha256_digest("uninitialized-dependency-fingerprint"),
            input_fingerprint: sha256_digest("uninitialized-input-fingerprint"),
            dependency_ids: Vec::new(),
            dependent_ids: Vec::new(),
            dependency_references: Vec::new(),
            unknown_dependencies: false,
            witness_neutral: Derived::default(),
            checkpoint_parts: Derived::default(),
        }
    }
}

fn build_drafts(files: &BTreeMap<String, FileKind>, parsed: &[ParsedManifest]) -> Vec<UnitDraft> {
    let mut drafts = BTreeMap::<String, UnitDraft>::new();
    let has_adapter = |adapter| files.values().any(|kind| kind.adapter() == Some(adapter));
    let mut add = |draft: UnitDraft| {
        let key = format!(
            "{}|{:?}|{}|{}",
            draft.adapter.as_str(),
            draft.kind,
            draft.unit_root,
            draft.locator
        );
        drafts.entry(key).or_insert(draft);
    };

    if has_adapter(AnalysisAdapter::Rust) {
        add(UnitDraft {
            adapter: AnalysisAdapter::Rust,
            role: AnalysisUnitRole::Executable,
            kind: AnalysisUnitKind::RepositoryAdapter,
            locator: "repository".to_owned(),
            unit_root: REPOSITORY_ROOT.to_owned(),
            manifest_paths: parsed
                .iter()
                .filter(|manifest| manifest.adapter == AnalysisAdapter::Rust)
                .map(|manifest| manifest.path.clone())
                .collect(),
        });
    }
    if has_adapter(AnalysisAdapter::Go)
        && !parsed.iter().any(|manifest| {
            manifest.adapter == AnalysisAdapter::Go && manifest.path.ends_with("go.mod")
        })
    {
        add(UnitDraft {
            adapter: AnalysisAdapter::Go,
            role: AnalysisUnitRole::Executable,
            kind: AnalysisUnitKind::RepositoryAdapter,
            locator: "repository".to_owned(),
            unit_root: REPOSITORY_ROOT.to_owned(),
            manifest_paths: Vec::new(),
        });
    }
    if has_adapter(AnalysisAdapter::Web)
        && !parsed.iter().any(|manifest| {
            manifest.adapter == AnalysisAdapter::Web && manifest.path.ends_with("package.json")
        })
    {
        add(UnitDraft {
            adapter: AnalysisAdapter::Web,
            role: AnalysisUnitRole::Executable,
            kind: AnalysisUnitKind::RepositoryAdapter,
            locator: "repository".to_owned(),
            unit_root: REPOSITORY_ROOT.to_owned(),
            manifest_paths: Vec::new(),
        });
    }

    for manifest in parsed {
        let root = manifest
            .path
            .rsplit_once('/')
            .map(|(parent, _)| parent.to_owned())
            .unwrap_or_else(|| REPOSITORY_ROOT.to_owned());
        match (
            manifest.adapter,
            manifest.path.rsplit('/').next().unwrap_or_default(),
        ) {
            (AnalysisAdapter::Rust, "Cargo.toml") => {
                if manifest.workspace {
                    add(UnitDraft {
                        adapter: AnalysisAdapter::Rust,
                        role: AnalysisUnitRole::Context,
                        kind: AnalysisUnitKind::RustWorkspace,
                        locator: if manifest.locator.is_empty() {
                            manifest.path.clone()
                        } else {
                            manifest.locator.clone()
                        },
                        unit_root: root.clone(),
                        manifest_paths: vec![manifest.path.clone()],
                    });
                }
                if !manifest.locator.is_empty() {
                    add(UnitDraft {
                        adapter: AnalysisAdapter::Rust,
                        role: AnalysisUnitRole::Context,
                        kind: AnalysisUnitKind::RustPackage,
                        locator: manifest.locator.clone(),
                        unit_root: root,
                        manifest_paths: vec![manifest.path.clone()],
                    });
                }
            }
            (AnalysisAdapter::Go, "go.mod") => add(UnitDraft {
                adapter: AnalysisAdapter::Go,
                role: AnalysisUnitRole::Executable,
                kind: AnalysisUnitKind::GoModule,
                locator: if manifest.locator.is_empty() {
                    manifest.path.clone()
                } else {
                    manifest.locator.clone()
                },
                unit_root: root,
                manifest_paths: vec![manifest.path.clone()],
            }),
            (AnalysisAdapter::Go, "go.work") => add(UnitDraft {
                adapter: AnalysisAdapter::Go,
                role: AnalysisUnitRole::Context,
                kind: AnalysisUnitKind::GoWorkspace,
                locator: manifest.path.clone(),
                unit_root: root,
                manifest_paths: vec![manifest.path.clone()],
            }),
            (AnalysisAdapter::Web, "pnpm-workspace.yaml" | "pnpm-workspace.yml") => {
                if !parsed.iter().any(|candidate| {
                    candidate.path == join_relative(&root, "package.json").unwrap_or_default()
                }) {
                    add(UnitDraft {
                        adapter: AnalysisAdapter::Web,
                        role: AnalysisUnitRole::Context,
                        kind: AnalysisUnitKind::WebWorkspace,
                        locator: manifest.path.clone(),
                        unit_root: root,
                        manifest_paths: vec![manifest.path.clone()],
                    });
                }
            }
            (AnalysisAdapter::Web, "package.json") => {
                if manifest.workspace {
                    add(UnitDraft {
                        adapter: AnalysisAdapter::Web,
                        role: AnalysisUnitRole::Context,
                        kind: AnalysisUnitKind::WebWorkspace,
                        locator: if manifest.locator.is_empty() {
                            manifest.path.clone()
                        } else {
                            manifest.locator.clone()
                        },
                        unit_root: root.clone(),
                        manifest_paths: vec![manifest.path.clone()],
                    });
                    if workspace_has_direct_web_sources(files, parsed, &manifest.path, &root) {
                        add(UnitDraft {
                            adapter: AnalysisAdapter::Web,
                            role: AnalysisUnitRole::Executable,
                            kind: AnalysisUnitKind::WebProject,
                            locator: if manifest.locator.is_empty() {
                                manifest.path.clone()
                            } else {
                                manifest.locator.clone()
                            },
                            unit_root: root,
                            manifest_paths: vec![manifest.path.clone()],
                        });
                    }
                } else {
                    add(UnitDraft {
                        adapter: AnalysisAdapter::Web,
                        role: AnalysisUnitRole::Executable,
                        kind: AnalysisUnitKind::WebProject,
                        locator: if manifest.locator.is_empty() {
                            manifest.path.clone()
                        } else {
                            manifest.locator.clone()
                        },
                        unit_root: root,
                        manifest_paths: vec![manifest.path.clone()],
                    });
                }
            }
            _ => {}
        }
    }

    // Go module units stay executable while package records preserve the
    // package context for dependency resolution and future capability use.
    let go_dirs = files
        .iter()
        .filter(|(_, kind)| **kind == FileKind::GoSource)
        .map(|(path, _)| {
            path.rsplit_once('/')
                .map(|(parent, _)| parent.to_owned())
                .unwrap_or_else(|| REPOSITORY_ROOT.to_owned())
        })
        .collect::<BTreeSet<_>>();
    for directory in go_dirs {
        add(UnitDraft {
            adapter: AnalysisAdapter::Go,
            role: AnalysisUnitRole::Context,
            kind: AnalysisUnitKind::GoPackage,
            locator: directory.clone(),
            unit_root: directory,
            manifest_paths: Vec::new(),
        });
    }
    drafts.into_values().collect()
}

/// Attach the active root workspace manifest to each module it governs.
///
/// `go` reads the active `go.work` while compiling a member, so that file is
/// part of the member's manifest input even when the module's own `go.mod`
/// is unchanged.  Keeping the path on the executable unit also makes a
/// workspace edit invalidate direct members through `manifest_fingerprint`;
/// dependency closure then carries that change to their dependents.  Nested
/// `go.work` files intentionally remain context-only records.
fn attach_active_go_workspace_manifests(units: &mut [AnalysisUnit], parsed: &[ParsedManifest]) {
    let Some(workspace) = parsed.iter().find(|manifest| {
        manifest.adapter == AnalysisAdapter::Go && manifest.workspace && manifest.path == "go.work"
    }) else {
        return;
    };
    let workspace_paths_are_uncertain = go_workspace_has_nonportable_paths(workspace);
    for unit in units.iter_mut().filter(|unit| {
        unit.adapter == AnalysisAdapter::Go && unit.kind == AnalysisUnitKind::GoModule
    }) {
        let Some(module_manifest) = unit
            .manifest_paths
            .iter()
            .find(|path| path.ends_with("go.mod"))
        else {
            continue;
        };
        if (workspace_paths_are_uncertain
            || go_workspace_contains_module(workspace, module_manifest))
            && !unit.manifest_paths.contains(&workspace.path)
        {
            unit.manifest_paths.push(workspace.path.clone());
        }
    }
}

fn active_go_workspace_member_ids(
    units: &[AnalysisUnit],
    parsed: &[ParsedManifest],
) -> Option<BTreeSet<String>> {
    let workspace = parsed.iter().find(|manifest| {
        manifest.adapter == AnalysisAdapter::Go && manifest.workspace && manifest.path == "go.work"
    })?;
    Some(
        units
            .iter()
            .filter(|unit| {
                unit.adapter == AnalysisAdapter::Go && unit.kind == AnalysisUnitKind::GoModule
            })
            .filter_map(|unit| {
                let module_manifest = unit
                    .manifest_paths
                    .iter()
                    .find(|path| path.ends_with("go.mod"))?;
                go_workspace_contains_module(workspace, module_manifest).then(|| unit.id.clone())
            })
            .collect(),
    )
}

fn go_workspace_has_nonportable_paths(workspace: &ParsedManifest) -> bool {
    workspace
        .workspace_members
        .iter()
        .any(|member| is_nonportable_go_path(member))
        || workspace.go_replacements.iter().any(|replacement| {
            replacement
                .local_path
                .as_deref()
                .is_some_and(is_nonportable_go_path)
        })
}

fn is_nonportable_go_path(path: &str) -> bool {
    path.starts_with('/') || path.contains('\\') || path.as_bytes().get(1) == Some(&b':')
}

fn add_unknown_go_workspace_dependencies(
    units: &[AnalysisUnit],
    references: &mut BTreeMap<String, Vec<AnalysisDependencyReference>>,
) {
    for unit in units.iter().filter(|unit| {
        unit.adapter == AnalysisAdapter::Go && unit.kind == AnalysisUnitKind::GoModule
    }) {
        references
            .entry(unit.id.clone())
            .or_default()
            .push(AnalysisDependencyReference {
                target_unit_id: None,
                specifier: "go.work:nonportable-path".to_owned(),
                kind: AnalysisDependencyKind::Context,
                resolution: AnalysisDependencyResolution::Unknown,
                evidence_path: Some("go.work".to_owned()),
            });
    }
}

fn workspace_has_direct_web_sources(
    files: &BTreeMap<String, FileKind>,
    parsed: &[ParsedManifest],
    manifest_path: &str,
    workspace_root: &str,
) -> bool {
    let child_roots = parsed
        .iter()
        .filter(|manifest| {
            manifest.adapter == AnalysisAdapter::Web
                && manifest.path.ends_with("package.json")
                && manifest.path != manifest_path
        })
        .filter_map(|manifest| {
            let root = manifest
                .path
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .unwrap_or(REPOSITORY_ROOT);
            is_within(root, workspace_root).then_some(root.to_owned())
        })
        .collect::<Vec<_>>();
    files.iter().any(|(path, kind)| {
        kind.adapter() == Some(AnalysisAdapter::Web)
            && kind.is_source()
            && is_within(path, workspace_root)
            && !child_roots.iter().any(|child| is_within(path, child))
    })
}

fn parse_manifests(
    root: &Path,
    paths: &[String],
    is_in_inventory: impl Fn(&str) -> bool,
) -> Result<Vec<ParsedManifest>> {
    let mut parsed = Vec::new();
    for path in paths {
        let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
        let text = String::from_utf8(bytes)
            .with_context(|| format!("analysis manifest {path} is not UTF-8"))?;
        let manifest = match classify_file(path) {
            FileKind::CargoManifest => parse_cargo_manifest(path, &text)?,
            FileKind::GoManifest => parse_go_mod_manifest(path, &text)?,
            FileKind::GoWorkspace => parse_go_work_manifest(path, &text)?,
            FileKind::WebManifest => parse_web_manifest(path, &text)?,
            FileKind::WebWorkspace => {
                let PnpmPackages { patterns, included } =
                    pnpm_packages(path, &text, &is_in_inventory, |file| {
                        let bytes = read_bounded(root, file, MAX_MANIFEST_BYTES).ok()?;
                        String::from_utf8(bytes).ok()
                    });
                ParsedManifest {
                    path: path.clone(),
                    adapter: AnalysisAdapter::Web,
                    locator: path.clone(),
                    dependencies: Vec::new(),
                    go_replacements: Vec::new(),
                    workspace_members: patterns
                        .unwrap_or_else(|| vec![UNREAD_WORKSPACE.to_owned()]),
                    included_paths: included,
                    workspace: true,
                }
            }
            _ => continue,
        };
        parsed.push(manifest);
    }
    // pnpm's own workspace declaration takes precedence over package.json.
    // Keep both files as inputs while exposing one workspace context.
    let pnpm_members = parsed
        .iter()
        .filter(|manifest| classify_file(&manifest.path) == FileKind::WebWorkspace)
        .map(|manifest| {
            (
                parent_directory(&manifest.path).to_owned(),
                manifest.workspace_members.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    for manifest in &mut parsed {
        if classify_file(&manifest.path) == FileKind::WebManifest
            && let Some(members) = pnpm_members.get(parent_directory(&manifest.path))
        {
            manifest.workspace = true;
            manifest.workspace_members = members.clone();
        }
    }
    parsed.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(parsed)
}

fn parse_cargo_manifest(path: &str, text: &str) -> Result<ParsedManifest> {
    let value: toml::Value =
        toml::from_str(text).with_context(|| format!("failed to parse Cargo manifest {path}"))?;
    let package_name = value
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let workspace = value.get("workspace").is_some();
    let mut dependencies = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = value.get(section).and_then(toml::Value::as_table) {
            for (name, spec) in table {
                let local_path = spec
                    .as_table()
                    .and_then(|table| table.get("path"))
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned);
                let external_hint = local_path.is_none();
                dependencies.push(RawDependency {
                    specifier: name.clone(),
                    version: None,
                    kind: local_path
                        .as_ref()
                        .map(|_| AnalysisDependencyKind::LocalPath)
                        .unwrap_or(AnalysisDependencyKind::ManifestDependency),
                    local_path,
                    workspace_name: None,
                    evidence_path: path.to_owned(),
                    external_hint,
                });
            }
        }
    }
    let workspace_members = value
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
        .map(|members| {
            members
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(ParsedManifest {
        path: path.to_owned(),
        adapter: AnalysisAdapter::Rust,
        locator: package_name,
        dependencies,
        go_replacements: Vec::new(),
        workspace_members,
        included_paths: Vec::new(),
        workspace,
    })
}

fn parse_go_mod_manifest(path: &str, text: &str) -> Result<ParsedManifest> {
    let mut locator = String::new();
    let mut dependencies = Vec::new();
    let mut go_replacements = Vec::new();
    let mut block = None::<&str>;
    for raw_line in text.lines() {
        let line = raw_line
            .split_once("//")
            .map_or(raw_line, |(line, _)| line)
            .trim();
        if line.is_empty() {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() == 2 && fields[1] == "(" && matches!(fields[0], "require" | "replace") {
            block = Some(fields[0]);
            continue;
        }
        if line == ")" {
            block = None;
            continue;
        }
        if let Some(kind) = block {
            match kind {
                "require" if !fields.is_empty() => {
                    dependencies.push(RawDependency {
                        specifier: fields[0].to_owned(),
                        version: fields.get(1).map(|value| (*value).to_owned()),
                        kind: AnalysisDependencyKind::ManifestDependency,
                        local_path: None,
                        workspace_name: None,
                        evidence_path: path.to_owned(),
                        external_hint: true,
                    });
                }
                "replace" => add_go_replacement(path, &fields, &mut go_replacements),
                _ => {}
            }
            continue;
        }
        match fields.first().copied() {
            Some("module") if fields.len() >= 2 => locator = fields[1].to_owned(),
            Some("require") if fields.len() >= 3 => dependencies.push(RawDependency {
                specifier: fields[1].to_owned(),
                version: fields.get(2).map(|value| (*value).to_owned()),
                kind: AnalysisDependencyKind::ManifestDependency,
                local_path: None,
                workspace_name: None,
                evidence_path: path.to_owned(),
                external_hint: true,
            }),
            Some("replace") => add_go_replacement(path, &fields[1..], &mut go_replacements),
            _ => {}
        }
    }
    Ok(ParsedManifest {
        path: path.to_owned(),
        adapter: AnalysisAdapter::Go,
        locator,
        dependencies,
        go_replacements,
        workspace_members: Vec::new(),
        workspace: false,
        included_paths: Vec::new(),
    })
}

fn add_go_replacement(path: &str, fields: &[&str], replacements: &mut Vec<GoReplacement>) {
    let Some(separator) = fields.iter().position(|field| *field == "=>") else {
        return;
    };
    let Some(old) = fields.first().copied() else {
        return;
    };
    let Some(replacement) = fields.get(separator + 1).copied() else {
        return;
    };
    let replacement_fields = fields.len().saturating_sub(separator + 1);
    if old.is_empty()
        || replacement.is_empty()
        || !(1..=2).contains(&separator)
        || !(1..=2).contains(&replacement_fields)
    {
        return;
    }
    let old_version = (separator == 2).then(|| fields[1].to_owned());
    let replacement_version = (replacement_fields == 2).then(|| fields[separator + 2].to_owned());
    let (new_module, local_path) = if is_local_specifier(replacement) {
        if replacement_fields != 1 {
            return;
        }
        (None, Some(replacement.to_owned()))
    } else {
        (Some(replacement.to_owned()), None)
    };
    replacements.push(GoReplacement {
        old_module: old.to_owned(),
        old_version,
        new_module,
        new_version: replacement_version,
        local_path,
        evidence_path: path.to_owned(),
    });
}

fn parse_go_work_manifest(path: &str, text: &str) -> Result<ParsedManifest> {
    let mut members = Vec::new();
    let mut go_replacements = Vec::new();
    let mut block = None::<&str>;
    for raw_line in text.lines() {
        let line = raw_line
            .split_once("//")
            .map_or(raw_line, |(line, _)| line)
            .trim();
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() == 2 && fields[1] == "(" && matches!(fields[0], "use" | "replace") {
            block = Some(fields[0]);
            continue;
        }
        if line == ")" {
            block = None;
            continue;
        }
        if let Some(kind) = block {
            match kind {
                "use" => {
                    if let Some(value) = line.split_whitespace().next()
                        && !value.is_empty()
                    {
                        members.push(value.to_owned());
                    }
                }
                "replace" => {
                    let fields = line.split_whitespace().collect::<Vec<_>>();
                    add_go_replacement(path, &fields, &mut go_replacements);
                }
                _ => {}
            }
        } else {
            match fields.first().copied() {
                Some("use") if fields.len() >= 2 => members.push(fields[1].to_owned()),
                Some("replace") if fields.len() >= 2 => {
                    add_go_replacement(path, &fields[1..], &mut go_replacements)
                }
                _ => {}
            }
        }
    }
    Ok(ParsedManifest {
        path: path.to_owned(),
        adapter: AnalysisAdapter::Go,
        locator: path.to_owned(),
        dependencies: Vec::new(),
        go_replacements,
        workspace_members: members,
        workspace: true,
        included_paths: Vec::new(),
    })
}

pub(crate) const WEB_SOURCE_SUFFIXES: [&str; 14] = [
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".astro", ".vue", ".svelte",
    ".md", ".mdx", ".html",
];

pub(crate) fn has_suffix(path: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| path.ends_with(suffix))
}

pub(crate) fn parent_directory(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or(REPOSITORY_ROOT, |(parent, _)| parent)
}

pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// A nearest workspace owns only its declared members. An excluded manifest
/// remains a standalone project, with its own package-name resolution scope.
fn attach_web_workspace_manifests(
    units: &mut [AnalysisUnit],
    parsed: &[ParsedManifest],
    files: &BTreeMap<String, FileKind>,
) -> BTreeMap<String, String> {
    let other_manifests = other_pnpm_manifests(files);
    let mut workspaces = BTreeMap::<String, (&ParsedManifest, Vec<String>)>::new();
    for manifest in parsed
        .iter()
        .filter(|manifest| manifest.adapter == AnalysisAdapter::Web && manifest.workspace)
    {
        let root = parent_directory(&manifest.path).to_owned();
        let entry = workspaces.entry(root).or_insert((manifest, Vec::new()));
        entry.1.push(manifest.path.clone());
        if classify_file(&manifest.path) == FileKind::WebWorkspace {
            entry.0 = manifest;
        }
    }
    let workspaces = workspaces
        .into_iter()
        .map(|(root, (manifest, paths))| {
            let globs = workspace_globs(&manifest.workspace_members);
            let is_member = |path: &str| {
                relative_to(parent_directory(path), &root).is_some_and(|directory| {
                    directory == REPOSITORY_ROOT || workspace_includes(&globs, directory)
                })
            };
            let mut config_paths = manifest.included_paths.clone();
            if classify_file(&manifest.path) == FileKind::WebWorkspace {
                // The worker reports them, but does not read them.
                let unread = other_manifests.iter().filter(|path| is_member(path));
                config_paths.extend(unread.map(|path| path.to_string()));
            }
            (root, (globs, paths, config_paths))
        })
        .collect::<BTreeMap<_, _>>();
    let mut scopes = BTreeMap::new();
    for unit in units
        .iter_mut()
        .filter(|unit| unit.adapter == AnalysisAdapter::Web)
    {
        let owner = workspaces
            .iter()
            .filter(|(root, _)| is_within(&unit.unit_root, root))
            .max_by_key(|(root, _)| root.len());
        let Some((root, (globs, paths, config_paths))) = owner else {
            scopes.insert(unit.id.clone(), unit.unit_root.clone());
            continue;
        };
        let relative = relative_to(&unit.unit_root, root).unwrap_or_default();
        let is_member = relative == REPOSITORY_ROOT || workspace_includes(globs, relative);
        let scope = if is_member { root } else { &unit.unit_root };
        scopes.insert(unit.id.clone(), scope.clone());
        // A pattern that was not applied may select this package, so its
        // result depends on the declaration too.
        if is_member || workspace_may_include(globs, relative) {
            unit.manifest_paths.extend(paths.iter().cloned());
            unit.config_paths.extend(config_paths.iter().cloned());
            unit.manifest_paths.sort();
            unit.manifest_paths.dedup();
        }
    }
    scopes
}

/// The manifests that pnpm takes for a package without a `package.json`.
fn other_pnpm_manifests(files: &BTreeMap<String, FileKind>) -> Vec<&str> {
    files
        .keys()
        .map(String::as_str)
        .filter(|path| {
            let (directory, name) = path.rsplit_once('/').unwrap_or((REPOSITORY_ROOT, path));
            matches!(name, "package.yaml" | "package.json5")
                && join_relative(directory, "package.json")
                    .is_some_and(|manifest| !files.contains_key(&manifest))
        })
        .collect()
}

/// The path from a directory that has it.
fn relative_to<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if path == root {
        return Some(REPOSITORY_ROOT);
    }
    if root == REPOSITORY_ROOT {
        return Some(path);
    }
    path.strip_prefix(root)?.strip_prefix('/')
}

fn add_web_workspace_members(
    units: &[AnalysisUnit],
    scopes: &BTreeMap<String, String>,
    references: &mut BTreeMap<String, Vec<AnalysisDependencyReference>>,
) {
    for workspace in units
        .iter()
        .filter(|unit| unit.kind == AnalysisUnitKind::WebWorkspace)
    {
        for member in units.iter().filter(|unit| {
            unit.kind == AnalysisUnitKind::WebProject
                && unit.unit_root != workspace.unit_root
                && scopes.get(&unit.id) == Some(&workspace.unit_root)
        }) {
            references
                .entry(workspace.id.clone())
                .or_default()
                .push(AnalysisDependencyReference {
                    target_unit_id: Some(member.id.clone()),
                    specifier: member.unit_root.clone(),
                    kind: AnalysisDependencyKind::WorkspaceMember,
                    resolution: AnalysisDependencyResolution::Resolved,
                    evidence_path: workspace.manifest_paths.first().cloned(),
                });
        }
    }
}

fn is_package_archive(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    [".tgz", ".tar", ".tar.gz"]
        .iter()
        .any(|extension| path.ends_with(extension))
}

fn is_relative_path(path: &str) -> bool {
    matches!(path.split('/').next(), Some("." | ".."))
}

/// The path in a declaration of a local directory or archive. Package managers
/// read `../lib` as `file:../lib`, while a bare `./lib.tgz` stays external.
/// `declaredLocalPath` in the Web worker applies the same rule.
fn web_local_path(specifier: &str) -> Option<&str> {
    if let Some(path) = specifier.strip_prefix("workspace:") {
        return (path.trim_end_matches('/') != "." && is_relative_path(path)).then_some(path);
    }
    if is_relative_path(specifier) {
        return (!is_package_archive(specifier)).then_some(specifier);
    }
    ["file:", "link:", "portal:"]
        .iter()
        .find_map(|protocol| specifier.strip_prefix(protocol))
}

fn web_workspace_name<'a>(name: &'a str, specifier: &'a str) -> Option<&'a str> {
    let declared = specifier.strip_prefix("workspace:")?;
    Some(workspace_alias_target(declared).unwrap_or(name))
}

/// `lib` in the declaration `"alias": "workspace:lib@*"`.
/// `namedWorkspacePackages` in the Web worker applies the same rule.
fn workspace_alias_target(declared: &str) -> Option<&str> {
    let base = if declared.starts_with('@') {
        declared.find('/')? + 1
    } else {
        0
    };
    let end = base + declared[base..].find('@')?;
    let is_name =
        end > base && !declared[base..].starts_with(['.', '_']) && !declared[base..].contains('/');
    is_name.then_some(&declared[..end])
}

fn parse_web_manifest(path: &str, text: &str) -> Result<ParsedManifest> {
    let value: Value = serde_json::from_str(text)
        .with_context(|| format!("failed to parse Web manifest {path}"))?;
    let locator = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let workspace_members = match value.get("workspaces") {
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::Object(object)) => object
            .get("packages")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let workspace = value.get("workspaces").is_some();
    let mut dependencies = Vec::new();
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(object) = value.get(section).and_then(Value::as_object) {
            for (name, spec) in object {
                let Some(specifier) = spec.as_str() else {
                    continue;
                };
                let local_path = web_local_path(specifier).map(str::to_owned);
                dependencies.push(RawDependency {
                    specifier: name.clone(),
                    version: None,
                    kind: local_path
                        .as_ref()
                        .map(|_| AnalysisDependencyKind::LocalPath)
                        .unwrap_or(AnalysisDependencyKind::ManifestDependency),
                    external_hint: local_path.is_none() && !specifier.starts_with("workspace:"),
                    local_path,
                    workspace_name: web_workspace_name(name, specifier).map(str::to_owned),
                    evidence_path: path.to_owned(),
                });
            }
        }
    }
    Ok(ParsedManifest {
        path: path.to_owned(),
        adapter: AnalysisAdapter::Web,
        locator,
        dependencies,
        go_replacements: Vec::new(),
        workspace_members,
        included_paths: Vec::new(),
        workspace,
    })
}

fn find_manifest_owner(manifest: &ParsedManifest, units: &[AnalysisUnit]) -> Option<String> {
    units
        .iter()
        .filter(|unit| unit.adapter == manifest.adapter)
        .filter(|unit| {
            manifest.adapter != AnalysisAdapter::Web
                || unit.unit_root == parent_directory(&manifest.path)
        })
        .filter(|unit| unit.manifest_paths.contains(&manifest.path))
        .filter(|unit| {
            if manifest.adapter == AnalysisAdapter::Go && manifest.path == "go.work" {
                return unit.kind == AnalysisUnitKind::GoWorkspace;
            }
            matches!(
                unit.kind,
                AnalysisUnitKind::RustPackage
                    | AnalysisUnitKind::RustWorkspace
                    | AnalysisUnitKind::GoModule
                    | AnalysisUnitKind::GoWorkspace
                    | AnalysisUnitKind::WebProject
                    | AnalysisUnitKind::WebWorkspace
            )
        })
        .min_by_key(|unit| (manifest_owner_rank(unit.kind), unit.id.as_str()))
        .map(|unit| unit.id.clone())
}

fn find_workspace_owner(manifest: &ParsedManifest, units: &[AnalysisUnit]) -> Option<String> {
    units
        .iter()
        .filter(|unit| unit.adapter == manifest.adapter)
        .filter(|unit| unit.manifest_paths.contains(&manifest.path))
        .filter(|unit| {
            matches!(
                unit.kind,
                AnalysisUnitKind::RustWorkspace
                    | AnalysisUnitKind::GoWorkspace
                    | AnalysisUnitKind::WebWorkspace
            )
        })
        .min_by_key(|unit| unit.id.as_str())
        .map(|unit| unit.id.clone())
}

/// Return the replacements that are effective for each Go module. A module
/// listed by the active repository-root go.work uses that workspace's
/// replacements; its own go.mod replacements are only a fallback when no
/// matching workspace directive governs the module. Conflicting directives at
/// the same version precedence remain in the returned set and resolve as
/// unknown rather than being selected by iteration order.
fn go_replacements_by_module(
    parsed: &[ParsedManifest],
    manifest_to_go_module_id: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<GoReplacement>> {
    let workspaces = parsed
        .iter()
        .filter(|manifest| {
            manifest.adapter == AnalysisAdapter::Go
                && manifest.workspace
                // The worker activates only the repository-root go.work.
                // Nested files remain context records and must not silently
                // alter module resolution for a root scan.
                && manifest.path == "go.work"
        })
        .collect::<Vec<_>>();
    let mut replacements_by_module = BTreeMap::new();
    for manifest in parsed.iter().filter(|manifest| {
        manifest.adapter == AnalysisAdapter::Go && manifest.path.ends_with("go.mod")
    }) {
        let Some(module_id) = manifest_to_go_module_id.get(&manifest.path) else {
            continue;
        };
        let matching_workspaces = workspaces
            .iter()
            .filter(|workspace| go_workspace_contains_module(workspace, &manifest.path))
            .collect::<Vec<_>>();
        let workspace_replacements = matching_workspaces
            .into_iter()
            .flat_map(|workspace| workspace.go_replacements.iter())
            .collect::<Vec<_>>();
        let mut replacements = Vec::new();
        for dependency in &manifest.dependencies {
            if workspace_replacements
                .iter()
                .any(|replacement| go_replacement_matches(replacement, dependency))
            {
                replacements.extend(
                    workspace_replacements
                        .iter()
                        .filter(|replacement| go_replacement_matches(replacement, dependency))
                        .map(|replacement| (*replacement).clone()),
                );
            } else {
                replacements.extend(
                    manifest
                        .go_replacements
                        .iter()
                        .filter(|replacement| go_replacement_matches(replacement, dependency))
                        .cloned(),
                );
            }
        }
        replacements.sort_by(|left, right| {
            go_replacement_sort_key(left).cmp(&go_replacement_sort_key(right))
        });
        replacements.dedup();
        replacements_by_module.insert(module_id.clone(), replacements);
    }
    replacements_by_module
}

fn go_replacement_matches(replacement: &GoReplacement, dependency: &RawDependency) -> bool {
    replacement.old_module == dependency.specifier
        && (replacement.old_version.is_none() || replacement.old_version == dependency.version)
}

fn go_replacement_sort_key(replacement: &GoReplacement) -> GoReplacementSortKey<'_> {
    (
        &replacement.old_module,
        replacement.old_version.as_deref(),
        replacement.new_module.as_deref(),
        replacement.new_version.as_deref(),
        replacement.local_path.as_deref(),
        &replacement.evidence_path,
    )
}

fn go_workspace_contains_module(workspace: &ParsedManifest, module_manifest: &str) -> bool {
    let module_dir = module_manifest
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or(REPOSITORY_ROOT);
    let workspace_dir = workspace
        .path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or(REPOSITORY_ROOT);
    workspace
        .workspace_members
        .iter()
        .filter_map(|member| join_relative(workspace_dir, member))
        .any(|member| member == module_dir)
}

fn manifest_owner_rank(kind: AnalysisUnitKind) -> u8 {
    match kind {
        AnalysisUnitKind::RustPackage
        | AnalysisUnitKind::GoModule
        | AnalysisUnitKind::WebProject => 0,
        AnalysisUnitKind::RustWorkspace
        | AnalysisUnitKind::GoWorkspace
        | AnalysisUnitKind::WebWorkspace => 1,
        AnalysisUnitKind::RepositoryAdapter | AnalysisUnitKind::GoPackage => 2,
    }
}

fn resolve_manifest_dependency(
    raw: &RawDependency,
    manifest: &ParsedManifest,
    units: &[AnalysisUnit],
    manifest_to_package_id: &BTreeMap<String, String>,
    manifest_to_go_module_id: &BTreeMap<String, String>,
    web_resolution: &WebResolutionContext<'_>,
    go_resolution: &GoResolutionContext<'_>,
) -> AnalysisDependencyReference {
    let mut target = None;
    let mut resolution = if raw.external_hint {
        AnalysisDependencyResolution::External
    } else {
        AnalysisDependencyResolution::Unknown
    };
    let mut kind = raw.kind;
    if manifest.adapter == AnalysisAdapter::Go {
        match select_go_replacement(go_resolution.replacements, raw) {
            Some(Err(())) => {
                return AnalysisDependencyReference {
                    target_unit_id: None,
                    specifier: raw.specifier.clone(),
                    kind: raw.kind,
                    resolution: AnalysisDependencyResolution::Unknown,
                    evidence_path: Some(raw.evidence_path.clone()),
                };
            }
            Some(Ok(replacement)) => {
                let (target, resolution) =
                    resolve_go_replacement_target(replacement, manifest_to_go_module_id);
                kind = replacement
                    .local_path
                    .as_ref()
                    .map(|_| AnalysisDependencyKind::LocalPath)
                    .unwrap_or(raw.kind);
                return AnalysisDependencyReference {
                    target_unit_id: target,
                    specifier: raw.specifier.clone(),
                    kind,
                    resolution,
                    evidence_path: Some(replacement.evidence_path.clone()),
                };
            }
            None => {}
        }
    }
    if let Some(local_path) = raw.local_path.as_deref()
        && let Some(manifest_path) =
            relative_manifest_path(manifest.adapter, &manifest.path, local_path)
        // Yarn matches the name, and counts a path from the workspace root.
        && (raw.workspace_name.is_none()
            || units.iter().any(|unit| {
                unit.adapter == AnalysisAdapter::Web
                    && unit.unit_root == parent_directory(&manifest_path)
            }))
    {
        target = match manifest.adapter {
            AnalysisAdapter::Rust => manifest_to_package_id.get(&manifest_path).cloned(),
            AnalysisAdapter::Go => manifest_to_go_module_id.get(&manifest_path).cloned(),
            // Members of a workspace also list its root manifest, so compare
            // the directory. A root without sources stays unknown: its exports
            // can lead to any member.
            AnalysisAdapter::Web => units
                .iter()
                .find(|unit| {
                    unit.kind == AnalysisUnitKind::WebProject
                        && unit.unit_root == parent_directory(&manifest_path)
                })
                .map(|unit| unit.id.clone()),
        };
        resolution = if target.is_some() {
            AnalysisDependencyResolution::Resolved
        } else {
            AnalysisDependencyResolution::Unknown
        };
    } else if manifest.adapter == AnalysisAdapter::Web {
        let scope = find_manifest_owner(manifest, units)
            .and_then(|id| web_resolution.scopes.get(&id).cloned())
            .unwrap_or_else(|| parent_directory(&manifest.path).to_owned());
        let name = raw.workspace_name.as_ref().unwrap_or(&raw.specifier);
        if let Some(ids) = web_resolution.name_index.get(&(scope, name.clone())) {
            if ids.len() == 1 {
                target = ids.first().cloned();
                resolution = AnalysisDependencyResolution::Resolved;
            } else {
                resolution = AnalysisDependencyResolution::Unknown;
            }
        } else if raw.specifier.starts_with(".") || raw.specifier.starts_with("/") {
            resolution = AnalysisDependencyResolution::Unknown;
        }
    } else if manifest.adapter == AnalysisAdapter::Go {
        let source_id = manifest_to_go_module_id.get(&manifest.path);
        let matches = units
            .iter()
            .filter(|unit| {
                unit.adapter == AnalysisAdapter::Go
                    && unit.kind == AnalysisUnitKind::GoModule
                    && unit.locator == raw.specifier
            })
            .filter(|target| {
                source_id.is_some_and(|source_id| {
                    go_module_in_local_closure(
                        go_resolution.active_workspace_member_ids,
                        source_id,
                        &target.id,
                    )
                })
            })
            .collect::<Vec<_>>();
        if matches.len() == 1 {
            target = Some(matches[0].id.clone());
            resolution = AnalysisDependencyResolution::Resolved;
        } else if matches.len() > 1 {
            resolution = AnalysisDependencyResolution::Unknown;
        }
    }
    AnalysisDependencyReference {
        target_unit_id: target,
        specifier: raw.specifier.clone(),
        kind,
        resolution,
        evidence_path: Some(raw.evidence_path.clone()),
    }
}

/// Whether `target_id` is part of the local module closure that the Go
/// command would use for `source_id` without consulting a replace directive.
/// A module is always in its own closure; another local module is only in it
/// when both are members of the active root go.work. Without an active
/// go.work, a sibling with a matching module path is fetched from the module
/// proxy by the Go command, so it must not be resolved locally here; local
/// replace directives are handled before this check.
fn go_module_in_local_closure(
    active_workspace_member_ids: Option<&BTreeSet<String>>,
    source_id: &str,
    target_id: &str,
) -> bool {
    source_id == target_id
        || active_workspace_member_ids.is_some_and(|member_ids| {
            member_ids.contains(source_id) && member_ids.contains(target_id)
        })
}

/// Go gives a versioned replacement precedence over a wildcard replacement.
/// At either precedence level, duplicate directives are ambiguous and must
/// remain unknown rather than being resolved by source order.
fn select_go_replacement<'a>(
    replacements: &'a [GoReplacement],
    dependency: &RawDependency,
) -> Option<Result<&'a GoReplacement, ()>> {
    let exact = replacements
        .iter()
        .filter(|replacement| {
            replacement.old_module == dependency.specifier
                && replacement.old_version.is_some()
                && replacement.old_version == dependency.version
        })
        .collect::<Vec<_>>();
    if exact.len() > 1 {
        return Some(Err(()));
    }
    if let Some(replacement) = exact.first() {
        return Some(Ok(replacement));
    }
    let wildcard = replacements
        .iter()
        .filter(|replacement| {
            replacement.old_module == dependency.specifier && replacement.old_version.is_none()
        })
        .collect::<Vec<_>>();
    if wildcard.len() > 1 {
        Some(Err(()))
    } else {
        wildcard.first().copied().map(Ok)
    }
}

fn resolve_go_replacement_target(
    replacement: &GoReplacement,
    manifest_to_go_module_id: &BTreeMap<String, String>,
) -> (Option<String>, AnalysisDependencyResolution) {
    if let Some(local_path) = replacement.local_path.as_deref() {
        if is_nonportable_go_path(local_path) {
            return (None, AnalysisDependencyResolution::Unknown);
        }
        let Some(manifest_path) =
            relative_manifest_path(AnalysisAdapter::Go, &replacement.evidence_path, local_path)
        else {
            return (None, AnalysisDependencyResolution::Unknown);
        };
        let Some(target) = manifest_to_go_module_id.get(&manifest_path).cloned() else {
            return (None, AnalysisDependencyResolution::Unknown);
        };
        return (Some(target), AnalysisDependencyResolution::Resolved);
    }
    if replacement.new_module.is_some() {
        // A module-path replacement remains a remote module from the core
        // planner's point of view. The worker only treats local replacement
        // paths as repository-local targets; a matching module name in this
        // checkout must not be mistaken for the selected remote version.
        return (None, AnalysisDependencyResolution::External);
    }
    (None, AnalysisDependencyResolution::Unknown)
}

fn resolve_workspace_member(
    member: &str,
    manifest: &ParsedManifest,
    units: &[AnalysisUnit],
    manifest_to_package_id: &BTreeMap<String, String>,
    manifest_to_go_module_id: &BTreeMap<String, String>,
) -> AnalysisDependencyReference {
    let target_paths = units
        .iter()
        .filter_map(|unit| {
            let manifest_path = unit.manifest_paths.first()?;
            let relative = relative_path_from_manifest(&manifest.path, manifest_path)?;
            glob_matches(member, &relative).then_some(manifest_path.clone())
        })
        .collect::<Vec<_>>();
    let target = match manifest.adapter {
        AnalysisAdapter::Rust => target_paths
            .iter()
            .find_map(|path| manifest_to_package_id.get(path).cloned()),
        AnalysisAdapter::Go => target_paths
            .iter()
            .find_map(|path| manifest_to_go_module_id.get(path).cloned()),
        AnalysisAdapter::Web => target_paths
            .iter()
            .find_map(|path| {
                units.iter().find(|unit| {
                    unit.kind == AnalysisUnitKind::WebProject
                        && unit
                            .manifest_paths
                            .iter()
                            .any(|candidate| candidate == path)
                })
            })
            .map(|unit| unit.id.clone()),
    };
    AnalysisDependencyReference {
        target_unit_id: target.clone(),
        specifier: member.to_owned(),
        kind: AnalysisDependencyKind::WorkspaceMember,
        resolution: if target.is_some() {
            AnalysisDependencyResolution::Resolved
        } else {
            AnalysisDependencyResolution::Unknown
        },
        evidence_path: Some(manifest.path.clone()),
    }
}

fn add_context_edges(
    units: &[AnalysisUnit],
    web_scopes: &BTreeMap<String, String>,
    references: &mut BTreeMap<String, Vec<AnalysisDependencyReference>>,
) {
    for executable in units.iter().filter(|unit| unit.is_executable()) {
        for context in units.iter().filter(|unit| {
            unit.adapter == executable.adapter
                && unit.role == AnalysisUnitRole::Context
                && (unit.adapter != AnalysisAdapter::Web
                    || web_scopes.get(&executable.id) == Some(&unit.unit_root))
                && (unit.kind != AnalysisUnitKind::GoPackage
                    || most_specific_executable(
                        &format!("{}/_", unit.unit_root),
                        AnalysisAdapter::Go,
                        units,
                    )
                    .is_some_and(|owner| owner.id == executable.id))
                && (unit.kind != AnalysisUnitKind::GoWorkspace
                    || unit
                        .manifest_paths
                        .iter()
                        .any(|path| executable.manifest_paths.contains(path)))
                && (is_within(&unit.unit_root, &executable.unit_root)
                    || is_within(&executable.unit_root, &unit.unit_root))
        }) {
            references.entry(executable.id.clone()).or_default().push(
                AnalysisDependencyReference {
                    target_unit_id: Some(context.id.clone()),
                    specifier: context.locator.clone(),
                    kind: AnalysisDependencyKind::Context,
                    resolution: AnalysisDependencyResolution::Resolved,
                    evidence_path: context.manifest_paths.first().cloned(),
                },
            );
        }
    }
}

fn web_name_index(
    units: &[AnalysisUnit],
    scopes: &BTreeMap<String, String>,
) -> BTreeMap<(String, String), Vec<String>> {
    let mut index = BTreeMap::<(String, String), Vec<String>>::new();
    for unit in units
        .iter()
        .filter(|unit| unit.kind == AnalysisUnitKind::WebProject)
    {
        if !unit.locator.is_empty() {
            index
                .entry((
                    scopes
                        .get(&unit.id)
                        .cloned()
                        .unwrap_or_else(|| unit.unit_root.clone()),
                    unit.locator.clone(),
                ))
                .or_default()
                .push(unit.id.clone());
        }
    }
    for ids in index.values_mut() {
        ids.sort();
        ids.dedup();
    }
    index
}

fn package_root_index(units: &[AnalysisUnit]) -> BTreeMap<(AnalysisAdapter, String), String> {
    units
        .iter()
        .filter(|unit| {
            matches!(
                unit.kind,
                AnalysisUnitKind::GoPackage | AnalysisUnitKind::WebProject
            )
        })
        .map(|unit| ((unit.adapter, unit.unit_root.clone()), unit.id.clone()))
        .collect()
}

fn add_static_source_imports(
    root: &Path,
    files: &BTreeMap<String, FileKind>,
    units: &mut [AnalysisUnit],
    package_root_index: &BTreeMap<(AnalysisAdapter, String), String>,
    references: &mut BTreeMap<String, Vec<AnalysisDependencyReference>>,
    context: &SourceImportPlanContext<'_>,
) -> Result<()> {
    let web_inputs = web_resolution::WebInputs::discover(root, files, units, context.web)?;
    let executable_index = ExecutableUnitIndex::new(units);
    // By unit. A config can bring in many files, so they are added once at the end.
    let mut used_configs = BTreeMap::<String, BTreeSet<&str>>::new();
    for unit in units.iter() {
        if unit.adapter == AnalysisAdapter::Web && unit.is_executable() {
            used_configs.insert(
                unit.id.clone(),
                web_inputs.package_configs(&unit.unit_root).collect(),
            );
        }
    }
    for (path, kind) in files {
        if !kind.is_source() {
            continue;
        }
        let Some(adapter) = kind.adapter() else {
            continue;
        };
        let Some(owner) = executable_index.lookup(path, adapter) else {
            continue;
        };
        let owner_id = owner.id.clone();
        if adapter == AnalysisAdapter::Web {
            used_configs
                .entry(owner_id.clone())
                .or_default()
                .extend(web_inputs.source_config(path));
        }
        let (imports, references_only) = match adapter {
            AnalysisAdapter::Go => (extract_go_imports(root, path)?, Vec::new()),
            AnalysisAdapter::Web => {
                extract_web_imports(root, path, web_inputs.tries_other_paths(path))?
            }
            AnalysisAdapter::Rust => Default::default(),
        };
        if imports.is_empty() && references_only.is_empty() {
            continue;
        }
        let go_resolution = GoImportResolutionContext {
            replacements: (adapter == AnalysisAdapter::Go)
                .then(|| context.go_replacements.get(&owner_id))
                .flatten()
                .map(Vec::as_slice)
                .unwrap_or_default(),
            active_workspace_member_ids: context.active_go_workspace,
            source_unit_id: &owner_id,
        };
        let path_options = if adapter == AnalysisAdapter::Web {
            web_inputs.path_options(path)
        } else {
            Vec::new()
        };
        let root_dirs = if adapter == AnalysisAdapter::Web {
            web_inputs.root_dirs(path)
        } else {
            Vec::new()
        };
        let imports = imports.into_iter().map(|specifier| (specifier, true));
        let references_only = references_only
            .into_iter()
            .map(|specifier| (specifier, false));
        for (specifier, is_loaded) in imports.chain(references_only) {
            if is_loaded
                && adapter == AnalysisAdapter::Web
                && let Some(directory) = specifier.strip_suffix("/*")
            {
                let mut targets: Vec<_> = globbed_directories(path, directory, files, units)
                    .iter()
                    .flat_map(|directory| web_units_of_directory(directory, units))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|id| (Some(id), AnalysisDependencyResolution::Resolved))
                    .collect();
                if targets.is_empty() {
                    targets.push((None, AnalysisDependencyResolution::Unknown));
                }
                references
                    .entry(owner_id.clone())
                    .or_default()
                    .extend(targets.into_iter().map(|(target_unit_id, resolution)| {
                        AnalysisDependencyReference {
                            target_unit_id,
                            specifier: specifier.clone(),
                            kind: AnalysisDependencyKind::SourceImport,
                            resolution,
                            evidence_path: Some(path.clone()),
                        }
                    }));
                continue;
            }
            let units_named = |package: &str| {
                let scope = context
                    .web
                    .scopes
                    .get(&owner_id)
                    .unwrap_or(&owner.unit_root);
                context
                    .web
                    .name_index
                    .get(&(scope.clone(), package.to_owned()))
                    .map(Vec::as_slice)
            };
            let package = web_import_package_name(web_imports::without_query(&specifier));
            let alias = (!specifier.starts_with(['.', '/']))
                .then(|| {
                    let named = || match units_named(package) {
                        Some([id]) => Some(id.clone()),
                        _ => None,
                    };
                    web_resolution::resolve_alias(&path_options, &specifier, files, units, named)
                })
                .flatten();
            let names_existing_file = !is_loaded
                && specifier.starts_with('.')
                && is_existing_file(root, path, &specifier);
            let in_root_dirs = (adapter == AnalysisAdapter::Web
                && specifier.starts_with('.')
                && !names_existing_file)
                .then(|| {
                    web_resolution::resolve_in_root_dirs(&root_dirs, path, &specifier, files, units)
                })
                .flatten();
            let (target, resolution) = if let Some(found) = alias.or(in_root_dirs) {
                found
            } else if let Some(owner) = (adapter == AnalysisAdapter::Web)
                .then(|| project_root_import_owner(path, &specifier, files, units))
                .flatten()
            {
                owner
            } else if adapter == AnalysisAdapter::Web
                && (web_imports::node_builtin(&specifier)
                    || web_imports::runtime_provided_module(&specifier))
            {
                (None, AnalysisDependencyResolution::External)
            } else if adapter == AnalysisAdapter::Web && !specifier.starts_with(['.', '/']) {
                match units_named(package) {
                    Some([id]) => (Some(id.clone()), AnalysisDependencyResolution::Resolved),
                    Some(_) => (None, AnalysisDependencyResolution::Unknown),
                    None => {
                        let types = if let Some(scoped) = package.strip_prefix('@') {
                            format!("@types/{}", scoped.replace('/', "__"))
                        } else {
                            format!("@types/{package}")
                        };
                        let declared =
                            references
                                .get(&owner_id)
                                .into_iter()
                                .flatten()
                                .find(|reference| {
                                    // npm names cannot contain `:`, so a scheme
                                    // specifier such as a runtime module's
                                    // subpath never matches a declaration.
                                    reference.kind != AnalysisDependencyKind::SourceImport
                                        && !package.contains(':')
                                        && (reference.specifier == package
                                            || reference.specifier == types)
                                });
                        (
                            None,
                            if web_imports::address(&specifier)
                                || web_inputs.external(&owner.unit_root, package)
                                // A source can ask for a package that may not be
                                // installed. No unit has that name.
                                || (!is_loaded && !package.starts_with('#'))
                                || declared.is_some_and(|reference| {
                                    reference.resolution == AnalysisDependencyResolution::External
                                })
                            {
                                AnalysisDependencyResolution::External
                            } else {
                                AnalysisDependencyResolution::Unknown
                            },
                        )
                    }
                }
            } else if !is_loaded && specifier.starts_with('/') {
                // The path leads out of the repository until a project root has the file.
                (None, AnalysisDependencyResolution::External)
            } else {
                resolve_source_import(
                    adapter,
                    path,
                    &specifier,
                    units,
                    package_root_index,
                    &go_resolution,
                )
            };
            // Without loading it, a source often names an asset or a fixture
            // outside every Web project. Nothing about a file that exists is unknown.
            let resolution = match resolution {
                AnalysisDependencyResolution::Unknown if names_existing_file => {
                    AnalysisDependencyResolution::External
                }
                resolution => resolution,
            };
            references
                .entry(owner_id.clone())
                .or_default()
                .push(AnalysisDependencyReference {
                    target_unit_id: target,
                    specifier,
                    kind: AnalysisDependencyKind::SourceImport,
                    resolution,
                    evidence_path: Some(path.clone()),
                });
        }
    }
    for unit in units {
        if let Some(configs) = used_configs.remove(&unit.id) {
            let paths = configs
                .into_iter()
                .flat_map(|config| web_inputs.files_read_for(config));
            unit.config_paths.extend(paths.cloned());
        }
    }
    Ok(())
}

/// The places in the repository of a directory that `import.meta.glob` names. The
/// worker skips a package without a name when its manifest only configures a
/// directory. The plan does not read that, so it takes the package around it too.
fn globbed_directories(
    source: &str,
    directory: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
) -> Vec<String> {
    if directory.starts_with('.') {
        return join_relative(parent_directory(source), directory)
            .into_iter()
            .collect();
    }
    let is_unnamed_package = |root: &str| {
        let manifest = format!("{root}/package.json");
        !has_astro_config(root, files)
            && units
                .iter()
                .any(|unit| unit.adapter == AnalysisAdapter::Web && unit.locator == manifest)
    };
    let mut roots = Vec::new();
    for root in web_project_roots(source, files) {
        roots.push(root);
        if !is_unnamed_package(root) {
            break;
        }
    }
    roots
        .into_iter()
        .filter_map(|root| join_relative(root, directory.trim_start_matches('/')))
        .collect()
}

/// The unit that holds the directory, and the units below it.
fn web_units_of_directory(directory: &str, units: &[AnalysisUnit]) -> BTreeSet<String> {
    let owner = most_specific_executable(directory, AnalysisAdapter::Web, units);
    let below = units.iter().filter(|unit| {
        unit.is_executable()
            && unit.adapter == AnalysisAdapter::Web
            && is_within(&unit.unit_root, directory)
    });
    owner
        .into_iter()
        .chain(below)
        .map(|unit| unit.id.clone())
        .collect()
}

struct ExecutableUnitIndex<'a> {
    rust: HashMap<&'a str, &'a AnalysisUnit>,
    go: HashMap<&'a str, &'a AnalysisUnit>,
    web: HashMap<&'a str, &'a AnalysisUnit>,
}

impl<'a> ExecutableUnitIndex<'a> {
    fn new(units: &'a [AnalysisUnit]) -> Self {
        let mut index = Self {
            rust: HashMap::new(),
            go: HashMap::new(),
            web: HashMap::new(),
        };
        for unit in units.iter().filter(|unit| unit.is_executable()) {
            let map = match unit.adapter {
                AnalysisAdapter::Rust => &mut index.rust,
                AnalysisAdapter::Go => &mut index.go,
                AnalysisAdapter::Web => &mut index.web,
            };
            map.entry(unit.unit_root.as_str())
                .and_modify(|current| {
                    if unit.id < current.id {
                        *current = unit;
                    }
                })
                .or_insert(unit);
        }
        index
    }

    fn lookup(&self, path: &str, adapter: AnalysisAdapter) -> Option<&'a AnalysisUnit> {
        let map = match adapter {
            AnalysisAdapter::Rust => &self.rust,
            AnalysisAdapter::Go => &self.go,
            AnalysisAdapter::Web => &self.web,
        };
        if map.is_empty() {
            return None;
        }
        if path.len() >= 2
            && let Some(&unit) = map.get(path)
        {
            return Some(unit);
        }
        for (slash, _) in path.rmatch_indices('/') {
            let prefix = &path[..slash];
            if prefix.len() >= 2
                && let Some(&unit) = map.get(prefix)
            {
                return Some(unit);
            }
        }
        let len1_prefix = if path.len() == 1 {
            Some(path)
        } else if path.as_bytes().get(1) == Some(&b'/') {
            Some(&path[..1])
        } else {
            None
        };
        let root_match = map.get(REPOSITORY_ROOT).copied();
        let prefix_match = len1_prefix
            .filter(|prefix| *prefix != REPOSITORY_ROOT)
            .and_then(|prefix| map.get(prefix).copied());
        match (prefix_match, root_match) {
            (Some(_), Some(_)) => None,
            (Some(unit), None) | (None, Some(unit)) => Some(unit),
            (None, None) => None,
        }
    }
}

fn most_specific_executable<'a>(
    path: &str,
    adapter: AnalysisAdapter,
    units: &'a [AnalysisUnit],
) -> Option<&'a AnalysisUnit> {
    let mut owner = None;
    let mut ambiguous = false;
    for candidate in units.iter().filter(|unit| {
        unit.is_executable() && unit.adapter == adapter && is_within(path, &unit.unit_root)
    }) {
        match owner {
            None => owner = Some(candidate),
            Some(current) if candidate.unit_root.len() > current.unit_root.len() => {
                owner = Some(candidate);
                ambiguous = false;
            }
            Some(current) if candidate.unit_root.len() == current.unit_root.len() => {
                if candidate.unit_root != current.unit_root {
                    // Two executable units can claim the same path only when
                    // their source scopes are ambiguous. Leave the path
                    // unowned so an executor cannot silently duplicate it.
                    ambiguous = true;
                } else if candidate.id < current.id {
                    owner = Some(candidate);
                }
            }
            Some(_) => {}
        }
    }
    (!ambiguous).then_some(owner).flatten()
}

fn extract_go_imports(root: &Path, path: &str) -> Result<Vec<String>> {
    let text = String::from_utf8_lossy(&read_bounded(root, path, MAX_MANIFEST_BYTES)?).into_owned();
    let mut imports = Vec::new();
    let mut block = false;
    for line in text.lines() {
        let line = line.split_once("//").map_or(line, |(line, _)| line).trim();
        if line.starts_with("import (") {
            block = true;
            continue;
        }
        if block && line == ")" {
            block = false;
            continue;
        }
        let value = if block {
            quoted_value(line)
        } else {
            line.strip_prefix("import ").and_then(quoted_value)
        };
        if let Some(value) = value
            && !value.starts_with(".")
            && imports.len() < MAX_IMPORTS_PER_FILE
        {
            imports.push(value);
        }
    }
    imports.sort();
    imports.dedup();
    Ok(imports)
}

fn metadata_beside(root: &Path, source_path: &str, relative: &str) -> Option<fs::Metadata> {
    let path = join_relative(parent_directory(source_path), relative)?;
    fs::symlink_metadata(root.join(path)).ok()
}

fn is_existing_file(root: &Path, source_path: &str, relative: &str) -> bool {
    metadata_beside(root, source_path, relative).is_some_and(|metadata| metadata.is_file())
}

/// What the Web worker can take for the file that a relative path names: the file
/// itself, or one that a bundler or TypeScript puts in its place. The plan names
/// those that exist, so that the unit runs again when one appears or goes away.
fn module_files(root: &Path, source_path: &str, named: &str) -> Vec<String> {
    let mut files = web_resolution::file_candidates(named);
    files.retain(|candidate| is_existing_file(root, source_path, candidate));
    files
}

/// The specifiers of the imports, and those that a source names without loading them.
/// `tries_other_paths` says that a relative path can lead to a file it does not spell.
fn extract_web_imports(
    root: &Path,
    path: &str,
    tries_other_paths: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    // Plain Markdown is still an owned source, but fenced documentation is
    // not an executable JavaScript module. MDX keeps its real ESM imports.
    if path.ends_with(".md") {
        return Ok(Default::default());
    }
    let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
    let text = String::from_utf8_lossy(&bytes);
    let extension = path.rsplit_once('.').map(|(_, extension)| extension);
    let is_javascript = matches!(extension, Some("js" | "jsx" | "mjs" | "cjs"));
    let imports = match extension {
        Some("astro") => web_imports::extract_astro(&text)?,
        _ => web_imports::extract(&text, is_javascript)?,
    };
    let web_imports::ModuleReferences { modules, urls } = match extension {
        Some("astro") => web_imports::extract_astro_module_references(&text)?,
        Some("tsx" | "jsx" | "js" | "mjs" | "cjs") => {
            web_imports::extract_jsx_module_references(&text)?
        }
        // The Web worker reads no code in these files.
        Some("vue" | "svelte" | "mdx" | "html") => Default::default(),
        _ => web_imports::extract_module_references(&text)?,
    };
    // `MAX_IMPORTS_PER_FILE` does not apply: a generated list of assets can be long.
    let modules = modules.into_iter().flat_map(|module| {
        if !module.starts_with('.') {
            return vec![without_module_query(&module).to_owned()];
        }
        let without_query = module.split(['?', '#']).next().unwrap_or(&module);
        // A directory can have an entry or an index file. Nothing else is named until
        // it is there, so that the unit runs again when it appears.
        let is_directory =
            metadata_beside(root, path, without_query).is_some_and(|metadata| !metadata.is_file());
        // A `#` or `?` can also belong to the name.
        let has_query = without_query != module;
        let files = std::iter::once(module.as_str())
            .chain(has_query.then_some(without_query))
            .map(|named| module_files(root, path, named))
            .find(|files| !files.is_empty())
            .unwrap_or_default();
        let names_a_file = files
            .iter()
            .any(|file| [module.as_str(), without_query].contains(&file.as_str()));
        // Without this very file, the worker looks where the options of a config lead.
        let is_open = is_directory || (tries_other_paths && !names_a_file);
        files
            .into_iter()
            .chain(is_open.then(|| module.clone()))
            .collect()
    });
    let files = urls.iter().flat_map(|url| module_files(root, path, url));
    let references_only = modules.chain(files).collect();
    Ok((imports, references_only))
}

/// Drops a query or a fragment, as `withoutQuery` in the Web worker does.
fn without_module_query(specifier: &str) -> &str {
    if specifier.contains([':', '!']) {
        return specifier;
    }
    // A `#` at the start names an import of the package itself.
    let mut rest = specifier.char_indices().skip(1);
    let end = rest.find(|(_, character)| matches!(character, '?' | '#'));
    end.map_or(specifier, |(end, _)| &specifier[..end])
}

fn quoted_value(value: &str) -> Option<String> {
    let first = value.find(['"', '\''])?;
    let quote = value.as_bytes()[first] as char;
    let value = &value[first + 1..];
    let end = value.find(quote)?;
    Some(value[..end].to_owned())
}

/// The unit of the file that a path from the project root, such as `/src/a.ts`,
/// names. The worker looks in the directory of the Astro config and in the package
/// of the source, the closer one first, then in the repository root. The plan does
/// not know which of them the worker takes, so the unit is unknown when they lead
/// to different ones.
fn project_root_import_owner(
    source_path: &str,
    specifier: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
) -> Option<(Option<String>, AnalysisDependencyResolution)> {
    let relative = specifier.strip_prefix('/')?.split(['?', '#']).next()?;
    let mut owners = web_project_roots(source_path, files)
        .filter_map(|directory| join_relative(directory, relative))
        .filter_map(|candidate| {
            let owner = web_resolution::source_owner(&candidate, files, units);
            // The manifest of a directory names its entry, which the plan does not read.
            let has_manifest = files.contains_key(&format!("{candidate}/package.json"));
            (owner.is_some() || has_manifest).then_some(owner)
        });
    let owner = owners.next()?;
    Some(if owner.is_some() && owners.all(|other| other == owner) {
        (owner, AnalysisDependencyResolution::Resolved)
    } else {
        (None, AnalysisDependencyResolution::Unknown)
    })
}

/// The directories above the source with a package or an Astro config, the closest
/// one first, and then the repository root.
fn web_project_roots<'a>(
    source_path: &'a str,
    files: &'a BTreeMap<String, FileKind>,
) -> impl Iterator<Item = &'a str> {
    source_path
        .rmatch_indices('/')
        .map(|(slash, _)| &source_path[..slash])
        .filter(|directory| {
            files.contains_key(&format!("{directory}/package.json"))
                || has_astro_config(directory, files)
        })
        .chain([REPOSITORY_ROOT])
}

fn has_astro_config(directory: &str, files: &BTreeMap<String, FileKind>) -> bool {
    let prefix = format!("{directory}/astro.config.");
    files
        .range(prefix.clone()..)
        .next()
        .is_some_and(|(path, _)| path.starts_with(&prefix))
}

fn resolve_source_import(
    adapter: AnalysisAdapter,
    source_path: &str,
    specifier: &str,
    units: &[AnalysisUnit],
    package_root_index: &BTreeMap<(AnalysisAdapter, String), String>,
    go_resolution: &GoImportResolutionContext<'_>,
) -> (Option<String>, AnalysisDependencyResolution) {
    if adapter == AnalysisAdapter::Go {
        match select_go_replacement_for_import(go_resolution.replacements, specifier) {
            Some(Err(())) => return (None, AnalysisDependencyResolution::Unknown),
            Some(Ok(replacement)) => {
                let suffix = specifier
                    .strip_prefix(&replacement.old_module)
                    .unwrap_or_default()
                    .trim_start_matches('/');
                let (target, resolution) = resolve_go_replacement_target_for_import(
                    replacement,
                    units,
                    package_root_index,
                    suffix,
                );
                return (target, resolution);
            }
            None => {}
        }
        let candidates = units
            .iter()
            .filter(|unit| unit.adapter == adapter && unit.kind == AnalysisUnitKind::GoModule)
            .filter(|target| {
                go_module_in_local_closure(
                    go_resolution.active_workspace_member_ids,
                    go_resolution.source_unit_id,
                    &target.id,
                )
            })
            .filter(|unit| {
                specifier == unit.locator || specifier.starts_with(&(unit.locator.clone() + "/"))
            })
            .collect::<Vec<_>>();
        // Module paths form namespaces: example.test/app/tools must win over
        // example.test/app for an import under the more specific path. Equal
        // module names in independent checkouts do not make self-imports
        // ambiguous; go/packages uses the importing module's own directory.
        let longest = candidates.iter().map(|unit| unit.locator.len()).max();
        let mut modules = candidates
            .into_iter()
            .filter(|unit| Some(unit.locator.len()) == longest)
            .collect::<Vec<_>>();
        if let Some(source) = modules
            .iter()
            .find(|unit| unit.id == go_resolution.source_unit_id)
            .copied()
        {
            modules = vec![source];
        }
        if modules.len() > 1 {
            return (None, AnalysisDependencyResolution::Unknown);
        }
        if let Some(module) = modules.first() {
            let suffix = specifier
                .strip_prefix(&module.locator)
                .unwrap_or_default()
                .trim_start_matches('/');
            let package_root = if suffix.is_empty() {
                module.unit_root.clone()
            } else {
                join_relative(&module.unit_root, suffix).unwrap_or_else(|| module.unit_root.clone())
            };
            if let Some(id) = package_root_index.get(&(adapter, package_root)).cloned() {
                return (Some(id), AnalysisDependencyResolution::Resolved);
            }
            return (None, AnalysisDependencyResolution::Unknown);
        }
        return (None, AnalysisDependencyResolution::External);
    }
    if specifier.starts_with(".") || specifier.starts_with("/") {
        let base = source_path
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or("");
        let Some(root) = join_relative(base, specifier) else {
            return (None, AnalysisDependencyResolution::Unknown);
        };
        let matches = units
            .iter()
            .filter(|unit| {
                unit.adapter == adapter
                    && unit.kind == AnalysisUnitKind::WebProject
                    && is_within(&root, &unit.unit_root)
            })
            .collect::<Vec<_>>();
        let longest = matches.iter().map(|unit| unit.unit_root.len()).max();
        let matches = matches
            .into_iter()
            .filter(|unit| Some(unit.unit_root.len()) == longest)
            .collect::<Vec<_>>();
        if matches.len() == 1 {
            return (
                Some(matches[0].id.clone()),
                AnalysisDependencyResolution::Resolved,
            );
        }
        if matches.len() > 1 {
            return (None, AnalysisDependencyResolution::Unknown);
        }
        return (None, AnalysisDependencyResolution::Unknown);
    }
    (None, AnalysisDependencyResolution::External)
}

fn select_go_replacement_for_import<'a>(
    replacements: &'a [GoReplacement],
    specifier: &str,
) -> Option<Result<&'a GoReplacement, ()>> {
    let longest = replacements
        .iter()
        .filter(|replacement| {
            specifier == replacement.old_module
                || specifier.starts_with(&(replacement.old_module.clone() + "/"))
        })
        .map(|replacement| replacement.old_module.len())
        .max()?;
    let candidates = replacements
        .iter()
        .filter(|replacement| {
            replacement.old_module.len() == longest
                && (specifier == replacement.old_module
                    || specifier.starts_with(&(replacement.old_module.clone() + "/")))
        })
        .collect::<Vec<_>>();
    let versioned = candidates
        .iter()
        .filter(|replacement| replacement.old_version.is_some())
        .copied()
        .collect::<Vec<_>>();
    if versioned.len() > 1 {
        return Some(Err(()));
    }
    if let Some(replacement) = versioned.first() {
        return Some(Ok(replacement));
    }
    if candidates.len() > 1 {
        Some(Err(()))
    } else {
        candidates.first().copied().map(Ok)
    }
}

fn resolve_go_replacement_target_for_import(
    replacement: &GoReplacement,
    units: &[AnalysisUnit],
    package_root_index: &BTreeMap<(AnalysisAdapter, String), String>,
    suffix: &str,
) -> (Option<String>, AnalysisDependencyResolution) {
    let target_module = if let Some(local_path) = replacement.local_path.as_deref() {
        if is_nonportable_go_path(local_path) {
            return (None, AnalysisDependencyResolution::Unknown);
        }
        let Some(manifest_path) =
            relative_manifest_path(AnalysisAdapter::Go, &replacement.evidence_path, local_path)
        else {
            return (None, AnalysisDependencyResolution::Unknown);
        };
        units
            .iter()
            .filter(|unit| {
                unit.adapter == AnalysisAdapter::Go
                    && unit.kind == AnalysisUnitKind::GoModule
                    && unit
                        .manifest_paths
                        .iter()
                        .any(|path| path == &manifest_path)
            })
            .collect::<Vec<_>>()
    } else if replacement.new_module.is_some() {
        return (None, AnalysisDependencyResolution::External);
    } else {
        return (None, AnalysisDependencyResolution::Unknown);
    };
    if target_module.len() != 1 {
        return (None, AnalysisDependencyResolution::Unknown);
    }
    let module = target_module[0];
    let package_root = if suffix.is_empty() {
        module.unit_root.clone()
    } else {
        let Some(root) = join_relative(&module.unit_root, suffix) else {
            return (None, AnalysisDependencyResolution::Unknown);
        };
        root
    };
    package_root_index
        .get(&(AnalysisAdapter::Go, package_root))
        .cloned()
        .map(|id| (Some(id), AnalysisDependencyResolution::Resolved))
        .unwrap_or((None, AnalysisDependencyResolution::Unknown))
}

fn finalize_units(
    units: &mut [AnalysisUnit],
    mut references: BTreeMap<String, Vec<AnalysisDependencyReference>>,
    files: &BTreeMap<String, FileKind>,
    digests: &BTreeMap<String, String>,
    input: &AnalysisPlanInput,
    global: &AnalysisInputFingerprints,
    declarations: Option<&str>,
) -> Result<()> {
    let all_config_paths = files
        .iter()
        .filter(|(_, kind)| kind.is_config())
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let mut sources_by_unit = HashMap::<String, Vec<String>>::new();
    {
        let executable_index = ExecutableUnitIndex::new(units);
        for (path, kind) in files {
            if !kind.is_source() {
                continue;
            }
            let Some(adapter) = kind.adapter() else {
                continue;
            };
            if let Some(owner) = executable_index.lookup(path, adapter) {
                sources_by_unit
                    .entry(owner.id.clone())
                    .or_default()
                    .push(path.clone());
            }
        }
    }
    for unit in units.iter_mut() {
        if unit.is_executable() {
            unit.source_paths = sources_by_unit.remove(&unit.id).unwrap_or_default();
        }
        unit.manifest_paths.sort();
        unit.manifest_paths.dedup();
        unit.source_paths.sort();
        unit.source_paths.dedup();
        let discovered_config_paths = std::mem::take(&mut unit.config_paths);
        unit.config_paths = if unit.is_executable() {
            all_config_paths
                .iter()
                .filter(|path| {
                    // Ancestor metadata keeps nested workspace lockfiles and
                    // compiler configuration in the unit's input proof.
                    *path == ".depgraph.toml"
                        || !path.contains('/')
                        || is_within(path, &unit.unit_root)
                        || is_within(&unit.unit_root, parent_directory(path))
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        unit.config_paths.extend(discovered_config_paths);
        unit.config_paths.sort();
        unit.config_paths.dedup();
        unit.profile_scope = profile_scope(unit, &input.profile_ids)?;
        unit.source_fingerprint = fingerprint_paths(digests, &unit.source_paths);
        unit.manifest_fingerprint = fingerprint_paths(digests, &unit.manifest_paths);
        unit.config_fingerprint = fingerprint_paths(digests, &unit.config_paths);
        let mut parts = BTreeMap::from([("configs".to_owned(), unit.config_fingerprint.clone())]);
        if unit.adapter == AnalysisAdapter::Web {
            let (lockfiles, configs): (Vec<_>, Vec<_>) = unit
                .config_paths
                .iter()
                .cloned()
                .partition(|path| is_web_lockfile(path));
            parts.insert("configs".into(), fingerprint_paths(digests, &configs));
            parts.insert("lockfiles".into(), fingerprint_paths(digests, &lockfiles));
            if let Some(declarations) = declarations {
                unit.config_fingerprint = sha256_digest(canonical_json(&json!({
                    "configs": unit.config_fingerprint,
                    "external_declarations": declarations,
                })));
            }
        }
        unit.checkpoint_parts = Derived(parts);
        unit.profile_fingerprint = unit.profile_scope.fingerprint.clone();
        unit.analyzer_fingerprint = global.analyzer_fingerprint.clone();
        let mut refs = references.remove(&unit.id).unwrap_or_default();
        refs.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
        refs.dedup();
        unit.unknown_dependencies = refs
            .iter()
            .any(|reference| reference.resolution == AnalysisDependencyResolution::Unknown);
        unit.dependency_references = refs;
        unit.dependency_ids = unit
            .dependency_references
            .iter()
            .filter_map(|reference| {
                (reference.resolution == AnalysisDependencyResolution::Resolved)
                    .then(|| reference.target_unit_id.clone())
                    .flatten()
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    }

    let adapter_fingerprints = adapter_fingerprints(units);
    let unit_index_by_id = units
        .iter()
        .enumerate()
        .map(|(index, unit)| (unit.id.clone(), index))
        .collect::<HashMap<_, _>>();
    let input_deps: Vec<Vec<usize>> = units
        .iter()
        .map(|unit| {
            input_dependency_ids(unit)
                .filter_map(|target_id| unit_index_by_id.get(target_id).copied())
                .collect()
        })
        .collect();
    let closure_signatures_by_unit: Vec<Value> = units
        .iter()
        .map(|target| {
            json!({
                "id": target.id,
                "source": target.source_fingerprint,
                "manifest": target.manifest_fingerprint,
                "config": target.config_fingerprint,
                "profile": target.profile_fingerprint,
                "analyzer": target.analyzer_fingerprint,
                "references": target.dependency_references,
                "unknown": target.unknown_dependencies,
            })
        })
        .collect();
    let mut dep_fingerprints = Vec::with_capacity(units.len());
    for (unit_index, unit) in units.iter().enumerate() {
        let mut dependency_payload = json!({
            "unit_id": unit.id,
            "references": unit.dependency_references,
        });
        let mut closure_indices = BTreeSet::new();
        let mut queue = VecDeque::from_iter(input_deps[unit_index].iter().copied());
        while let Some(target_idx) = queue.pop_front() {
            if !closure_indices.insert(target_idx) {
                continue;
            }
            queue.extend(input_deps[target_idx].iter().copied());
        }
        let mut closure_pairs: Vec<(&str, usize)> = closure_indices
            .into_iter()
            .map(|target_idx| (units[target_idx].id.as_str(), target_idx))
            .collect();
        closure_pairs.sort_unstable_by(|left, right| left.0.cmp(right.0));
        let closure_signatures = closure_pairs
            .into_iter()
            .map(|(_, target_idx)| closure_signatures_by_unit[target_idx].clone())
            .collect::<Vec<_>>();
        dependency_payload["transitive_dependencies"] = Value::Array(closure_signatures);
        if unit.unknown_dependencies {
            dependency_payload["adapter_fingerprint"] = json!(adapter_fingerprints[&unit.adapter]);
        }
        // The unit's own references follow from its sources; the part names
        // only what its dependencies contribute.
        // A unit that imports its own files lists itself; that is a sources
        // change.
        let closure_fingerprint = sha256_digest(canonical_json(&json!({
            "transitive_dependencies": dependency_payload["transitive_dependencies"]
                .as_array()
                .map(|signatures| signatures
                    .iter()
                    .filter(|signature| signature["id"] != unit.id.as_str())
                    .collect::<Vec<_>>()),
            "adapter_fingerprint": dependency_payload.get("adapter_fingerprint"),
        })));
        let dependency_fingerprint = sha256_digest(canonical_json(&dependency_payload));
        let input_fingerprint = sha256_digest(canonical_json(&json!({
            "contract_version": ANALYSIS_PLAN_CONTRACT_VERSION,
            "source_fingerprint": unit.source_fingerprint,
            "manifest_fingerprint": unit.manifest_fingerprint,
            "config_fingerprint": unit.config_fingerprint,
            "profile_fingerprint": unit.profile_fingerprint,
            "analyzer_fingerprint": unit.analyzer_fingerprint,
            "dependency_fingerprint": dependency_fingerprint,
        })));
        dep_fingerprints.push((
            dependency_fingerprint,
            input_fingerprint,
            closure_fingerprint,
        ));
    }
    for (unit, (dependency_fingerprint, input_fingerprint, closure_fingerprint)) in
        units.iter_mut().zip(dep_fingerprints)
    {
        for (name, value) in [
            ("sources", &unit.source_fingerprint),
            ("manifests", &unit.manifest_fingerprint),
            ("profile", &unit.profile_fingerprint),
            ("analyzer", &unit.analyzer_fingerprint),
            ("dependencies", &closure_fingerprint),
        ] {
            unit.checkpoint_parts.0.insert(name.into(), value.clone());
        }
        unit.dependency_fingerprint = dependency_fingerprint;
        unit.input_fingerprint = input_fingerprint;
    }
    let mut dependents_by_id = BTreeMap::<String, BTreeSet<String>>::new();
    for unit in units.iter() {
        for dependency_id in &unit.dependency_ids {
            dependents_by_id
                .entry(dependency_id.clone())
                .or_default()
                .insert(unit.id.clone());
        }
    }
    for unit in units.iter_mut() {
        unit.dependent_ids = dependents_by_id
            .remove(&unit.id)
            .map(|ids| ids.into_iter().collect())
            .unwrap_or_default();
    }
    Ok(())
}

/// Workspace membership describes topology, not an input read by every
/// sibling compiler context. Preserve those graph edges without invalidating
/// all siblings whenever an unrelated member's source changes.
pub(crate) fn input_dependency_ids(unit: &AnalysisUnit) -> impl Iterator<Item = &String> {
    unit.dependency_references
        .iter()
        .filter(|reference| {
            reference.kind != AnalysisDependencyKind::WorkspaceMember
                && reference.resolution == AnalysisDependencyResolution::Resolved
        })
        .filter_map(|reference| reference.target_unit_id.as_ref())
}

fn profile_scope(unit: &AnalysisUnit, definition_ids: &[String]) -> Result<AnalysisProfileScope> {
    let mut definition_ids = definition_ids.to_vec();
    definition_ids.sort();
    definition_ids.dedup();
    let mut scoped_ids = definition_ids
        .iter()
        .map(|definition_id| {
            stable_id_from_value(
                "analysis-profile-scope",
                &json!({
                    "adapter": unit.adapter.as_str(),
                    "unit_id": unit.id,
                    "definition_id": definition_id,
                }),
            )
        })
        .collect::<Vec<_>>();
    scoped_ids.sort();
    scoped_ids.dedup();
    let fingerprint = sha256_digest(canonical_json(&json!({
        "definition_ids": definition_ids,
        "scoped_ids": scoped_ids,
    })));
    Ok(AnalysisProfileScope {
        definition_ids,
        scoped_ids,
        fingerprint,
    })
}

fn adapter_fingerprints(units: &[AnalysisUnit]) -> BTreeMap<AnalysisAdapter, String> {
    let mut records = BTreeMap::<AnalysisAdapter, Vec<Value>>::new();
    for unit in units {
        records.entry(unit.adapter).or_default().push(json!({
            "id": unit.id,
            "source": unit.source_fingerprint,
            "manifest": unit.manifest_fingerprint,
            "config": unit.config_fingerprint,
            "profile": unit.profile_fingerprint,
            "analyzer": unit.analyzer_fingerprint,
        }));
    }
    records
        .into_iter()
        .map(|(adapter, mut values)| {
            values.sort_by_key(canonical_json);
            (
                adapter,
                sha256_digest(canonical_json(&Value::Array(values))),
            )
        })
        .collect()
}

fn dependency_groups(units: &[AnalysisUnit]) -> Result<Vec<AnalysisDependencyGroup>> {
    let adjacency = units
        .iter()
        .map(|unit| (unit.id.clone(), unit.dependency_ids.clone()))
        .collect::<BTreeMap<_, _>>();
    if adjacency.values().map(Vec::len).sum::<usize>() > MAX_PLAN_EDGES {
        bail!("analysis plan exceeds its closed dependency edge limit");
    }

    let mut reverse = BTreeMap::<String, Vec<String>>::new();
    for (from, targets) in &adjacency {
        for target in targets {
            reverse
                .entry(target.clone())
                .or_default()
                .push(from.clone());
        }
    }
    for values in reverse.values_mut() {
        values.sort();
    }

    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    for id in adjacency.keys() {
        dfs_order(id, &adjacency, &mut visited, &mut order);
    }
    visited.clear();
    let mut components = Vec::new();
    for id in order.into_iter().rev() {
        if visited.contains(&id) {
            continue;
        }
        let mut component = Vec::new();
        dfs_component(&id, &reverse, &mut visited, &mut component);
        component.sort();
        components.push(component);
    }

    let group_for_unit = components
        .iter()
        .enumerate()
        .flat_map(|(index, component)| component.iter().map(move |id| (id.clone(), index)))
        .collect::<BTreeMap<_, _>>();
    let cyclic_components = components
        .iter()
        .map(|component| {
            component.len() > 1
                || component
                    .first()
                    .is_some_and(|id| adjacency[id].iter().any(|target| target == id))
        })
        .collect::<Vec<_>>();
    let group_ids = components
        .iter()
        .zip(&cyclic_components)
        .map(|(component, &cyclic)| {
            stable_id_from_value(
                "analysis-dependency-group",
                &json!({"unit_ids": component, "cyclic": cyclic}),
            )
        })
        .collect::<Vec<_>>();
    let mut groups = Vec::<AnalysisDependencyGroup>::with_capacity(components.len());
    for (component_index, component) in components.iter().enumerate() {
        let cyclic = cyclic_components[component_index];
        let id = group_ids[component_index].clone();
        let mut outgoing = BTreeSet::new();
        for unit_id in component {
            for target in &adjacency[unit_id] {
                if group_for_unit[target] != group_for_unit[unit_id] {
                    outgoing.insert(group_for_unit[target]);
                }
            }
        }
        let mut outgoing_group_ids = outgoing
            .into_iter()
            .map(|index| group_ids[index].clone())
            .collect::<Vec<_>>();
        outgoing_group_ids.sort();
        groups.push(AnalysisDependencyGroup {
            id,
            unit_ids: component.clone(),
            outgoing_group_ids,
            cyclic,
        });
    }
    groups.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(groups)
}

fn dfs_order(
    id: &str,
    adjacency: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
    order: &mut Vec<String>,
) {
    let mut stack = vec![(id.to_owned(), false)];
    while let Some((current, exiting)) = stack.pop() {
        if exiting {
            order.push(current);
            continue;
        }
        if !visited.insert(current.clone()) {
            continue;
        }
        stack.push((current.clone(), true));
        if let Some(targets) = adjacency.get(&current) {
            for target in targets.iter().rev() {
                stack.push((target.clone(), false));
            }
        }
    }
}

fn dfs_component(
    id: &str,
    reverse: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
    component: &mut Vec<String>,
) {
    let mut stack = vec![id.to_owned()];
    while let Some(current) = stack.pop() {
        if !visited.insert(current.clone()) {
            continue;
        }
        component.push(current.clone());
        if let Some(sources) = reverse.get(&current) {
            for source in sources.iter().rev() {
                stack.push(source.clone());
            }
        }
    }
}

fn canonicalize_plan(mut plan: AnalysisPlan, assign_plan_id: bool) -> Result<AnalysisPlan> {
    if plan.contract_version != ANALYSIS_PLAN_CONTRACT_VERSION {
        bail!("unsupported analysis plan contract version");
    }
    if plan.repository_root != REPOSITORY_ROOT {
        bail!("analysis plan repository_root must be .");
    }
    validate_id(
        "analysis plan repository_identity",
        &plan.repository_identity,
        "analysis-repository",
    )?;
    validate_sha256("analysis plan inventory_digest", &plan.inventory_digest)?;
    validate_sha256("analysis plan input_fingerprint", &plan.input_fingerprint)?;
    if !assign_plan_id {
        validate_id("analysis plan plan_id", &plan.plan_id, "analysis-plan")?;
    }
    validate_sha256("analysis plan input_digest", &plan.input_digest)?;
    if plan.input_digest != plan.input_fingerprint {
        bail!("analysis plan input_digest must equal input_fingerprint");
    }
    for fingerprint in [
        &plan.fingerprints.source_fingerprint,
        &plan.fingerprints.manifest_fingerprint,
        &plan.fingerprints.config_fingerprint,
        &plan.fingerprints.profile_fingerprint,
        &plan.fingerprints.analyzer_fingerprint,
    ] {
        validate_sha256("analysis plan fingerprint", fingerprint)?;
    }
    if plan.units.len() > MAX_PLAN_UNITS {
        bail!("analysis plan exceeds its closed unit limit");
    }
    plan.units.sort_by(|left, right| left.id.cmp(&right.id));
    let mut ids = BTreeSet::new();
    for unit in &mut plan.units {
        validate_analysis_unit(unit)?;
        if !ids.insert(unit.id.clone()) {
            bail!("analysis plan contains duplicate unit id");
        }
        unit.manifest_paths.sort();
        unit.manifest_paths.dedup();
        unit.source_paths.sort();
        unit.source_paths.dedup();
        unit.config_paths.sort();
        unit.config_paths.dedup();
        unit.dependency_ids.sort();
        unit.dependency_ids.dedup();
        unit.dependent_ids.sort();
        unit.dependent_ids.dedup();
        unit.dependency_references
            .sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
        unit.dependency_references.dedup();
        unit.profile_scope.definition_ids.sort();
        unit.profile_scope.definition_ids.dedup();
        unit.profile_scope.scoped_ids.sort();
        unit.profile_scope.scoped_ids.dedup();
        validate_profile_scope(unit)?;
    }
    for unit in &plan.units {
        for dependency_id in &unit.dependency_ids {
            if !ids.contains(dependency_id) {
                bail!(
                    "analysis unit {} references an unknown dependency {}",
                    unit.id,
                    dependency_id
                );
            }
        }
        for dependent_id in &unit.dependent_ids {
            if !ids.contains(dependent_id) {
                bail!(
                    "analysis unit {} references an unknown dependent {}",
                    unit.id,
                    dependent_id
                );
            }
        }
        for reference in &unit.dependency_references {
            match reference.resolution {
                AnalysisDependencyResolution::Resolved => {
                    let Some(target_id) = reference.target_unit_id.as_ref() else {
                        bail!("resolved dependency reference on {} has no target", unit.id);
                    };
                    if !ids.contains(target_id) {
                        bail!(
                            "analysis unit {} references an unknown target {}",
                            unit.id,
                            target_id
                        );
                    }
                }
                AnalysisDependencyResolution::External | AnalysisDependencyResolution::Unknown => {
                    if reference.target_unit_id.is_some() {
                        bail!(
                            "non-resolved dependency reference on {} has a target",
                            unit.id
                        );
                    }
                }
            }
        }
    }
    let mut expected_dependents = BTreeMap::<String, BTreeSet<String>>::new();
    for unit in &plan.units {
        for dependency_id in &unit.dependency_ids {
            expected_dependents
                .entry(dependency_id.clone())
                .or_default()
                .insert(unit.id.clone());
        }
    }
    for unit in &plan.units {
        let expected = expected_dependents
            .get(&unit.id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>();
        if unit.dependent_ids != expected {
            bail!("analysis unit {} has inconsistent dependent_ids", unit.id);
        }
    }
    plan.dependency_groups
        .sort_by(|left, right| left.id.cmp(&right.id));
    let mut group_ids = BTreeSet::new();
    let mut unit_groups = BTreeMap::<String, String>::new();
    for group in &mut plan.dependency_groups {
        validate_id(
            "analysis dependency group id",
            &group.id,
            "analysis-dependency-group",
        )?;
        group.unit_ids.sort();
        group.unit_ids.dedup();
        group.outgoing_group_ids.sort();
        group.outgoing_group_ids.dedup();
        let expected_id = stable_id_from_value(
            "analysis-dependency-group",
            &json!({"unit_ids": group.unit_ids, "cyclic": group.cyclic}),
        );
        if group.id != expected_id {
            bail!("analysis dependency group id does not match its contents");
        }
        if !group_ids.insert(group.id.clone()) {
            bail!("analysis plan contains duplicate dependency group id");
        }
        for unit_id in &group.unit_ids {
            if !ids.contains(unit_id) {
                bail!("analysis dependency group references an unknown unit");
            }
            if unit_groups
                .insert(unit_id.clone(), group.id.clone())
                .is_some()
            {
                bail!("analysis plan assigns a unit to multiple dependency groups");
            }
        }
    }
    if unit_groups.len() != plan.units.len() {
        bail!("analysis plan dependency groups do not cover every unit");
    }
    for group in &plan.dependency_groups {
        for outgoing_id in &group.outgoing_group_ids {
            if !group_ids.contains(outgoing_id) {
                bail!("analysis dependency group references an unknown outgoing group");
            }
        }
    }
    plan.limitations.sort();
    plan.limitations.dedup();
    let expected_plan_id = plan_id(&plan);
    if assign_plan_id {
        plan.plan_id = expected_plan_id;
        validate_id("analysis plan plan_id", &plan.plan_id, "analysis-plan")?;
    } else if plan.plan_id != expected_plan_id {
        bail!("analysis plan plan_id does not match its canonical contents");
    }
    Ok(plan)
}

fn plan_id(plan: &AnalysisPlan) -> String {
    stable_id_from_value(
        "analysis-plan",
        &json!({
            "contract_version": plan.contract_version,
            "repository_identity": plan.repository_identity,
            "inventory_digest": plan.inventory_digest,
            "fingerprints": plan.fingerprints,
            "input_fingerprint": plan.input_fingerprint,
            "units": plan.units,
            "dependency_groups": plan.dependency_groups,
            "limitations": plan.limitations,
        }),
    )
}

fn validate_analysis_unit(unit: &AnalysisUnit) -> Result<()> {
    validate_id("analysis unit id", &unit.id, "analysis-unit")?;
    validate_bounded_string(
        "analysis unit locator",
        &unit.locator,
        MAX_PLAN_STRING_CHARS,
    )?;
    validate_repository_path("analysis unit root", &unit.unit_root)?;
    let expected_role = match unit.kind {
        AnalysisUnitKind::RepositoryAdapter
        | AnalysisUnitKind::GoModule
        | AnalysisUnitKind::WebProject => AnalysisUnitRole::Executable,
        AnalysisUnitKind::RustWorkspace
        | AnalysisUnitKind::RustPackage
        | AnalysisUnitKind::GoWorkspace
        | AnalysisUnitKind::GoPackage
        | AnalysisUnitKind::WebWorkspace => AnalysisUnitRole::Context,
    };
    if unit.role != expected_role {
        bail!("analysis unit role does not match its kind");
    }
    let expected_adapter = match unit.kind {
        AnalysisUnitKind::RepositoryAdapter => None,
        AnalysisUnitKind::RustWorkspace | AnalysisUnitKind::RustPackage => {
            Some(AnalysisAdapter::Rust)
        }
        AnalysisUnitKind::GoWorkspace
        | AnalysisUnitKind::GoModule
        | AnalysisUnitKind::GoPackage => Some(AnalysisAdapter::Go),
        AnalysisUnitKind::WebWorkspace | AnalysisUnitKind::WebProject => Some(AnalysisAdapter::Web),
    };
    if expected_adapter.is_some_and(|adapter| unit.adapter != adapter) {
        bail!("analysis unit adapter does not match its kind");
    }
    if unit.id != analysis_unit_id(unit.adapter, unit.kind, &unit.unit_root, &unit.locator) {
        bail!("analysis unit id does not match its canonical identity");
    }
    for path in unit
        .manifest_paths
        .iter()
        .chain(&unit.source_paths)
        .chain(&unit.config_paths)
    {
        validate_repository_path("analysis unit path", path)?;
    }
    for fingerprint in [
        &unit.source_fingerprint,
        &unit.manifest_fingerprint,
        &unit.config_fingerprint,
        &unit.profile_fingerprint,
        &unit.analyzer_fingerprint,
        &unit.dependency_fingerprint,
        &unit.input_fingerprint,
        &unit.profile_scope.fingerprint,
    ] {
        validate_sha256("analysis unit fingerprint", fingerprint)?;
    }
    Ok(())
}

fn validate_profile_scope(unit: &AnalysisUnit) -> Result<()> {
    let expected = profile_scope(unit, &unit.profile_scope.definition_ids)?;
    if expected.scoped_ids != unit.profile_scope.scoped_ids
        || expected.fingerprint != unit.profile_scope.fingerprint
    {
        bail!("analysis unit profile scope is inconsistent");
    }
    Ok(())
}

fn analysis_unit_id(
    adapter: AnalysisAdapter,
    kind: AnalysisUnitKind,
    unit_root: &str,
    locator: &str,
) -> String {
    stable_id_from_value(
        "analysis-unit",
        &json!({
            "contract_version": ANALYSIS_PLAN_CONTRACT_VERSION,
            "adapter": adapter,
            "kind": kind,
            "unit_root": unit_root,
            "locator": locator,
        }),
    )
}

pub fn canonical_analysis_unit_id(
    adapter: AnalysisAdapter,
    kind: AnalysisUnitKind,
    unit_root: &str,
    locator: &str,
) -> Result<String> {
    validate_repository_path("analysis unit root", unit_root)?;
    validate_bounded_string("analysis unit locator", locator, MAX_PLAN_STRING_CHARS)?;
    Ok(analysis_unit_id(adapter, kind, unit_root, locator))
}

fn global_fingerprints(
    files: &BTreeMap<String, FileKind>,
    digests: &BTreeMap<String, String>,
    config: &Config,
    input: &AnalysisPlanInput,
    source_paths: &[String],
    manifest_paths: &[String],
    config_paths: &[String],
) -> Result<(AnalysisInputFingerprints, String)> {
    let source_fingerprint = fingerprint_paths(digests, source_paths);
    let manifest_fingerprint = fingerprint_paths(digests, manifest_paths);
    let config_file_fingerprint = fingerprint_paths(digests, config_paths);
    let config_fingerprint = sha256_digest(canonical_json(&json!({
        "config": serde_json::to_value(config)?,
        "repository_config_files": config_file_fingerprint,
    })));
    let profile_fingerprint = sha256_digest(canonical_json(&json!({
        "profile_definition_ids": input.profile_ids,
    })));
    let analyzer_fingerprint = canonical_analyzer_fingerprint(&input.analyzer_fingerprint);
    let fingerprints = AnalysisInputFingerprints {
        source_fingerprint,
        manifest_fingerprint,
        config_fingerprint,
        profile_fingerprint,
        analyzer_fingerprint,
    };
    let input_fingerprint = sha256_digest(canonical_json(&json!({
        "contract_version": ANALYSIS_PLAN_CONTRACT_VERSION,
        "inventory": inventory_digest(files),
        "fingerprints": fingerprints,
    })));
    Ok((fingerprints, input_fingerprint))
}

fn inventory_digest(files: &BTreeMap<String, FileKind>) -> String {
    let records = files
        .iter()
        .map(|(path, kind)| json!({"path": path, "kind": kind_name(*kind)}))
        .collect::<Vec<_>>();
    sha256_digest(canonical_json(&json!({
        "contract_version": ANALYSIS_PLAN_CONTRACT_VERSION,
        "files": records,
    })))
}

fn repository_identity(root: &Path) -> String {
    let remote = fs::read_to_string(root.join(".git/config"))
        .ok()
        .and_then(|text| {
            let mut in_origin = false;
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with('[') {
                    in_origin = line == "[remote \"origin\"]";
                } else if in_origin && let Some(value) = line.strip_prefix("url = ") {
                    return Some(value.trim().to_owned());
                }
            }
            None
        });
    stable_id_from_value(
        "analysis-repository",
        &json!({
            "contract_version": ANALYSIS_PLAN_CONTRACT_VERSION,
            "remote_origin": remote.unwrap_or_else(|| "unbound-repository".to_owned()),
        }),
    )
}

fn kind_name(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Other => "other",
        FileKind::RustSource => "rust_source",
        FileKind::GoSource => "go_source",
        FileKind::WebSource => "web_source",
        FileKind::CargoManifest => "cargo_manifest",
        FileKind::GoManifest => "go_manifest",
        FileKind::GoWorkspace => "go_workspace",
        FileKind::WebManifest => "web_manifest",
        FileKind::WebWorkspace => "web_workspace",
        FileKind::Config => "config",
    }
}

fn fingerprint_paths(digests: &BTreeMap<String, String>, paths: &[String]) -> String {
    let records = paths
        .iter()
        .map(|path| json!({"path": path, "digest": digests.get(path)}))
        .collect::<Vec<_>>();
    sha256_digest(canonical_json(&Value::Array(records)))
}

fn hash_repository_file(root: &Path, relative: &str, buffer: &mut [u8]) -> Result<String> {
    let absolute = root.join(relative);
    let metadata = fs::symlink_metadata(&absolute)
        .with_context(|| format!("failed to inspect analysis input {relative}"))?;
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(&absolute)
            .with_context(|| format!("failed to inspect analysis symlink {relative}"))?;
        let target = if target.is_absolute() {
            "external-symlink".to_owned()
        } else {
            target.to_string_lossy().replace('\\', "/")
        };
        return Ok(sha256_digest(format!("symlink:{target}")));
    }
    if !metadata.is_file() {
        return Ok(sha256_digest("non-file"));
    }
    let mut file = File::open(&absolute)
        .with_context(|| format!("failed to read analysis input {relative}"))?;
    let mut hasher = Sha256::new();
    loop {
        let count = file
            .read(buffer)
            .with_context(|| format!("failed to hash analysis input {relative}"))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn read_bounded(root: &Path, relative: &str, limit: usize) -> Result<Vec<u8>> {
    let absolute = root.join(relative);
    let metadata = fs::symlink_metadata(&absolute)
        .with_context(|| format!("failed to inspect analysis input {relative}"))?;
    if metadata.file_type().is_symlink() {
        bail!("analysis input {relative} must not be a symlink");
    }
    if !metadata.is_file() {
        bail!("analysis input {relative} must be a regular file");
    }
    let file = File::open(&absolute)
        .with_context(|| format!("failed to read analysis input {relative}"))?;
    let mut bytes = Vec::new();
    file.take((limit as u64) + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        bail!("analysis input {relative} exceeds its closed manifest limit");
    }
    Ok(bytes)
}

fn sha256_digest(value: impl AsRef<[u8]>) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(value.as_ref())))
}

fn canonical_analyzer_fingerprint(value: &str) -> String {
    if value.starts_with("sha256:")
        && value.len() == 71
        && value[7..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        value.to_owned()
    } else {
        sha256_digest(canonical_json(&json!({"analyzer": value})))
    }
}

fn validate_id(field: &str, value: &str, prefix: &str) -> Result<()> {
    validate_bounded_string(field, value, MAX_PLAN_STRING_CHARS)?;
    if !value.starts_with(&format!("{prefix}:sha256:"))
        || value.len() != prefix.len() + 8 + 64
        || !value[prefix.len() + 8..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("{field} is not a canonical {prefix} ID");
    }
    Ok(())
}

fn validate_sha256(field: &str, value: &str) -> Result<()> {
    if value.len() != 71
        || !value.starts_with("sha256:")
        || !value[7..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("{field} is not a canonical sha256 fingerprint");
    }
    Ok(())
}

fn validate_bounded_string(field: &str, value: &str, max_chars: usize) -> Result<()> {
    if value.is_empty() || value.chars().count() > max_chars || value.chars().any(char::is_control)
    {
        bail!("{field} is empty, too long, or contains control characters");
    }
    Ok(())
}

fn validate_repository_path(field: &str, path: &str) -> Result<()> {
    if path == REPOSITORY_ROOT {
        return Ok(());
    }
    if path.is_empty()
        || path.len() > MAX_PLAN_PATH_CHARS
        || path.contains('\\')
        || path.contains('\0')
    {
        bail!("{field} is not a canonical repository-relative path");
    }
    let value = Path::new(path);
    if value.is_absolute()
        || value.components().any(|component| {
            !matches!(component, Component::Normal(_))
                || component.as_os_str().to_str().is_none_or(str::is_empty)
        })
    {
        bail!("{field} is not a canonical repository-relative path");
    }
    Ok(())
}

fn relative_manifest_path(
    adapter: AnalysisAdapter,
    manifest_path: &str,
    local_path: &str,
) -> Option<String> {
    let base = manifest_path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("");
    let file_name = match adapter {
        AnalysisAdapter::Rust => "Cargo.toml",
        AnalysisAdapter::Go => "go.mod",
        AnalysisAdapter::Web => "package.json",
    };
    join_relative(base, &format!("{local_path}/{file_name}"))
}

fn relative_path_from_manifest(manifest_path: &str, target_path: &str) -> Option<String> {
    let base = manifest_path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("");
    let target_dir = target_path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("");
    let target_dir = if target_dir.is_empty() {
        REPOSITORY_ROOT
    } else {
        target_dir
    };
    if target_dir == base || (base.is_empty() && target_dir == REPOSITORY_ROOT) {
        return Some(REPOSITORY_ROOT.to_owned());
    }
    if base.is_empty() {
        return Some(target_dir.to_owned());
    }
    target_dir
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
        .map(str::to_owned)
}

pub(crate) fn join_relative(base: &str, candidate: &str) -> Option<String> {
    if candidate.starts_with('/') || candidate.contains('\\') || candidate.contains('\0') {
        return None;
    }
    let mut components = Vec::<String>::new();
    if base != REPOSITORY_ROOT && !base.is_empty() {
        components.extend(base.split('/').map(str::to_owned));
    }
    for component in candidate.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop()?;
            }
            value => components.push(value.to_owned()),
        }
    }
    if components.is_empty() {
        Some(REPOSITORY_ROOT.to_owned())
    } else {
        Some(components.join("/"))
    }
}

fn is_local_specifier(value: &str) -> bool {
    value == "."
        || value == ".."
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with('/')
        || value.contains('\\')
        || value.as_bytes().get(1) == Some(&b':')
}

pub(crate) fn is_within(path: &str, root: &str) -> bool {
    root == REPOSITORY_ROOT
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    let pattern = pattern.trim_matches('/').trim_start_matches("./");
    let value = value.trim_matches('/');
    let value = value.split('/').collect::<Vec<_>>();
    glob_segments(pattern.split('/'), &value, segment_matches)[value.len()]
}

/// Whether the pattern matches the first `n` segments, for each `n`. `matches`
/// also decides which segments a `**` can stand for.
fn glob_segments<'a>(
    pattern: impl IntoIterator<Item = &'a str>,
    value: &[&str],
    matches: impl Fn(&str, &str) -> bool,
) -> Vec<bool> {
    let mut matched = vec![false; value.len() + 1];
    matched[0] = true;
    for segment in pattern {
        let mut next = vec![false; value.len() + 1];
        if segment == "**" {
            next[0] = matched[0];
        }
        for index in 0..value.len() {
            next[index + 1] = if segment == "**" {
                matched[index + 1] || (next[index] && matches(segment, value[index]))
            } else {
                matched[index] && matches(segment, value[index])
            };
        }
        matched = next;
    }
    matched
}

fn segment_matches(pattern: &str, value: &str) -> bool {
    let value = value.chars().collect::<Vec<_>>();
    let mut matched = vec![false; value.len() + 1];
    matched[0] = true;
    for ch in pattern.chars() {
        let mut next = vec![false; value.len() + 1];
        if ch == '*' {
            next[0] = matched[0];
        }
        for index in 0..value.len() {
            next[index + 1] = if ch == '*' {
                matched[index + 1] || next[index]
            } else {
                matched[index] && (ch == '?' || ch == value[index])
            };
        }
        matched = next;
    }
    matched[value.len()]
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use super::*;

    const ANALYSIS_PLAN_SCHEMA: &str =
        include_str!("../../../schemas/depgraph-analysis-plan-v1.schema.json");

    fn input() -> AnalysisPlanInput {
        AnalysisPlanInput::new(["profile:web:source"], "web-worker@unit-test")
    }

    #[test]
    fn a_pnpm_lockfile_of_a_branch_is_a_lockfile_of_the_web_units() {
        for name in ["pnpm-lock.main.yaml", "a/pnpm-lock.feature!one.v2.yaml"] {
            assert_eq!(classify_file(name), FileKind::Config, "{name}");
            assert!(
                is_web_lockfile(name) && is_web_shared_metadata(name),
                "{name}"
            );
            // Its bytes stay part of every key, as the worker picks one by the branch.
            assert!(!is_web_witnessed_lockfile(name), "{name}");
        }
        for name in [
            "pnpm-lock..yaml",
            "pnpm-lock.yaml.bak",
            "my-pnpm-lock.main.yaml",
        ] {
            assert!(!is_web_lockfile(name), "{name}");
        }
    }

    #[test]
    fn an_ignored_workspace_pattern_keeps_the_declaration_as_an_input() -> Result<()> {
        for (pattern, reads_declaration) in [
            ("a' *alias '", true),
            (&*"a".repeat(4_097), true),
            ("!!packages/*", true),
            ("packages/@(a|b)", true),
            ("!packages/@(a|b)", false),
            ("apps/*", false),
        ] {
            let root = tempfile::tempdir()?;
            let package = root.path().join("packages/a");
            fs::create_dir_all(&package)?;
            fs::write(package.join("package.json"), r#"{"name":"a"}"#)?;
            fs::write(package.join("index.ts"), "export const value = 42;\n")?;
            fs::write(
                root.path().join("pnpm-workspace.yaml"),
                format!("packages:\n  - '{pattern}'\n"),
            )?;
            let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
            let unit = plan
                .units
                .iter()
                .find(|unit| unit.unit_root == "packages/a" && unit.is_executable())
                .context("packages/a has no unit")?;
            assert_eq!(
                unit.manifest_paths
                    .contains(&"pnpm-workspace.yaml".to_owned()),
                reads_declaration,
                "{pattern}"
            );
        }
        Ok(())
    }

    #[test]
    fn nested_pnpm_scopes_bind_all_members_and_isolate_names_and_inputs() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(
            root.path().join("go.mod"),
            "module example.test/root\ngo 1.23\n",
        )?;
        fs::write(root.path().join("main.go"), "package root\n")?;
        for scope in ["frontend", "tools"] {
            for relative in [
                "apps/web",
                "packages/shared",
                "packages/unused",
                "packages/excluded",
            ] {
                let directory = root.path().join(scope).join(relative);
                fs::create_dir_all(&directory)?;
                let manifest = if relative == "apps/web" {
                    json!({"name":"app","dependencies":{"@example/shared":"workspace:*","missing-here":"workspace:*"}})
                } else {
                    json!({"name": if relative == "packages/shared" { "@example/shared" } else if scope == "tools" && relative == "packages/unused" { "missing-here" } else { relative }})
                };
                fs::write(directory.join("package.json"), manifest.to_string())?;
                fs::write(directory.join("index.ts"), "export const value = 42;\n")?;
            }
            fs::write(
                root.path().join(scope).join("package.json"),
                json!({"name":scope,"packageManager":"pnpm@10","workspaces":["wrong/*"]})
                    .to_string(),
            )?;
            fs::write(
                root.path().join(scope).join("pnpm-workspace.yaml"),
                "packages:\n  - '{apps,packages}/*'\n  - '!packages/excluded' # keep it standalone\n",
            )?;
            fs::write(
                root.path().join(scope).join("pnpm-lock.yaml"),
                "lockfileVersion: '9.0'\n",
            )?;
        }
        let before = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let project = |root: &str| {
            before
                .units
                .iter()
                .find(|unit| unit.kind == AnalysisUnitKind::WebProject && unit.unit_root == root)
                .unwrap()
        };
        let app = project("frontend/apps/web");
        let shared = project("frontend/packages/shared");
        assert!(app.dependency_ids.contains(&shared.id));
        assert!(
            !app.dependency_ids
                .contains(&project("tools/packages/shared").id)
        );
        assert!(
            app.dependency_references
                .iter()
                .any(|reference| reference.specifier == "missing-here"
                    && reference.resolution == AnalysisDependencyResolution::Unknown)
        );
        assert!(
            app.manifest_paths
                .contains(&"frontend/pnpm-workspace.yaml".to_owned())
        );
        assert!(
            app.config_paths
                .contains(&"frontend/pnpm-lock.yaml".to_owned())
        );
        assert!(
            !app.config_paths
                .contains(&"tools/pnpm-lock.yaml".to_owned())
        );
        let workspace = before
            .units
            .iter()
            .find(|unit| {
                unit.kind == AnalysisUnitKind::WebWorkspace && unit.unit_root == "frontend"
            })
            .unwrap();
        let members = workspace
            .dependency_references
            .iter()
            .filter(|reference| reference.kind == AnalysisDependencyKind::WorkspaceMember)
            .collect::<Vec<_>>();
        assert_eq!(members.len(), 3);
        assert!(
            !workspace
                .dependency_ids
                .contains(&project("frontend/packages/excluded").id)
        );

        // Use the independently resolved shared package for selective reuse:
        // the app intentionally contains an unknown dependency above.
        fs::write(
            root.path().join("tools/packages/shared/index.ts"),
            "export const value = 99;\n",
        )?;
        let after = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        assert_eq!(
            before.unit(&shared.id).unwrap().input_fingerprint,
            after.unit(&shared.id).unwrap().input_fingerprint
        );
        fs::write(
            root.path().join("frontend/pnpm-lock.yaml"),
            "lockfileVersion: '9.1'\n",
        )?;
        let changed = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        assert_ne!(
            before.unit(&shared.id).unwrap().input_fingerprint,
            changed.unit(&shared.id).unwrap().input_fingerprint
        );
        Ok(())
    }

    #[test]
    fn an_included_file_is_an_input_of_the_packages_that_it_can_select() -> Result<()> {
        let root = tempfile::tempdir()?;
        let write = |path: &str, text: &str| -> Result<()> {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().context("no parent")?)?;
            Ok(fs::write(path, text)?)
        };
        write("package.json", r#"{"name":"root"}"#)?;
        write(
            "pnpm-workspace.yaml",
            "include:\n  ./config/ws.yaml: [packages]\n",
        )?;
        write("config/ws.yaml", "packages:\n  - ../packages/*\n")?;
        write(
            "packages/app/package.json",
            r#"{"name":"app","dependencies":{"lib":"workspace:*"}}"#,
        )?;
        write("packages/app/index.ts", "import \"lib\";\n")?;
        write("packages/lib/package.json", r#"{"name":"lib"}"#)?;
        write("packages/lib/index.ts", "export {};\n")?;
        let project = |unit_root: &str| -> Result<AnalysisUnit> {
            discover_analysis_plan(root.path(), &Config::default(), &input())?
                .units
                .into_iter()
                .find(|unit| {
                    unit.kind == AnalysisUnitKind::WebProject && unit.unit_root == unit_root
                })
                .context("no unit")
        };
        let before = project("packages/app")?;
        assert!(before.config_paths.contains(&"config/ws.yaml".to_owned()));
        assert!(before.dependency_ids.contains(&project("packages/lib")?.id));
        write(
            "config/ws.yaml",
            "packages:\n  - ../packages/*\n  - ../tools/*\n",
        )?;
        assert_ne!(
            before.input_fingerprint,
            project("packages/app")?.input_fingerprint
        );
        // Without the file the packages are not known, so each keeps its own scope.
        fs::remove_file(root.path().join("config/ws.yaml"))?;
        assert!(project("packages/app")?.dependency_ids.is_empty());
        Ok(())
    }

    #[test]
    fn a_manifest_that_is_not_read_is_an_input_of_its_pnpm_workspace() -> Result<()> {
        let root = tempfile::tempdir()?;
        let write = |path: &str, text: &str| -> Result<()> {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().context("no parent")?)?;
            Ok(fs::write(path, text)?)
        };
        write("package.json", r#"{"name":"root"}"#)?;
        write("pnpm-workspace.yaml", "packages:\n  - packages/*\n")?;
        write("packages/app/package.json", r#"{"name":"app"}"#)?;
        write("packages/app/index.ts", "export {};\n")?;
        let configs = || -> Result<Vec<String>> {
            let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
            let app = plan
                .units
                .into_iter()
                .find(|unit| unit.unit_root == "packages/app");
            Ok(app.context("no unit")?.config_paths)
        };
        let before = configs()?;
        write("packages/a/package.yaml", "name: a\n")?;
        write("packages/b/package.json5", "{name: 'b'}\n")?;
        // Outside the workspace, and beside the manifest that pnpm takes first.
        write("other/package.yaml", "name: other\n")?;
        write("packages/c/package.json", r#"{"name":"c"}"#)?;
        write("packages/c/package.yaml", "name: c\n")?;
        let mut expected = before;
        expected.extend([
            "packages/a/package.yaml".to_owned(),
            "packages/b/package.json5".to_owned(),
        ]);
        expected.sort();
        assert_eq!(configs()?, expected);
        Ok(())
    }

    #[test]
    fn workspace_static_patterns_are_anchored_and_support_flow_lists() -> Result<()> {
        let patterns = pnpm_workspace::pnpm_workspace_packages(
            r#"packages: ["packages/*", "packages/with\"quote/*", 'packages/with,comma/*', "!packages/excluded"] # static [comment]
catalog: {}
"#,
        )
        .context("packages were not read")?;
        let globs = workspace_globs(&patterns);
        assert!(workspace_includes(&globs, "packages/shared"));
        assert!(workspace_includes(&globs, "packages/with\"quote/lib"));
        assert!(workspace_includes(&globs, "packages/with,comma/lib"));
        assert!(!workspace_includes(&globs, "packages/excluded"));
        assert!(!glob_matches("packages/shared", "packages/not-shared"));
        assert!(glob_matches(
            "packages/**/src/*",
            "packages/a/b/src/index.ts"
        ));
        Ok(())
    }

    #[test]
    fn flow_workspace_list_with_comment_preserves_nested_member_scope() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("frontend/apps/web/src"))?;
        fs::create_dir_all(root.path().join("frontend/packages/shared/src"))?;
        fs::write(
            root.path().join("frontend/pnpm-workspace.yaml"),
            r#"packages: ["apps/*", "packages/*"] # trailing comment [not a member]
"#,
        )?;
        fs::write(
            root.path().join("frontend/apps/web/package.json"),
            r#"{"name":"web","dependencies":{"@example/shared":"workspace:*"}}"#,
        )?;
        fs::write(
            root.path().join("frontend/packages/shared/package.json"),
            r#"{"name":"@example/shared","version":"1.0.0"}"#,
        )?;
        fs::write(
            root.path().join("frontend/apps/web/src/index.ts"),
            "import { shared } from \"@example/shared\";\nexport const web = shared;\n",
        )?;
        fs::write(
            root.path().join("frontend/packages/shared/src/index.ts"),
            "export const shared = 1;\n",
        )?;

        let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let project = |unit_root: &str| {
            plan.units
                .iter()
                .find(|unit| {
                    unit.kind == AnalysisUnitKind::WebProject && unit.unit_root == unit_root
                })
                .unwrap()
        };
        let app = project("frontend/apps/web");
        let shared = project("frontend/packages/shared");
        let workspace = plan
            .units
            .iter()
            .find(|unit| {
                unit.kind == AnalysisUnitKind::WebWorkspace && unit.unit_root == "frontend"
            })
            .unwrap();

        assert!(
            app.manifest_paths
                .contains(&"frontend/pnpm-workspace.yaml".to_owned())
        );
        assert!(
            shared
                .manifest_paths
                .contains(&"frontend/pnpm-workspace.yaml".to_owned())
        );
        assert!(app.dependency_ids.contains(&shared.id));
        assert!(workspace.dependency_ids.contains(&app.id));
        assert!(workspace.dependency_ids.contains(&shared.id));
        Ok(())
    }

    fn polyglot_fixture(root: &Path) -> Result<()> {
        fs::create_dir_all(root.join("apps/web/src"))?;
        fs::create_dir_all(root.join("packages/shared"))?;
        fs::create_dir_all(root.join("services/a"))?;
        fs::create_dir_all(root.join("services/b"))?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"packages/shared\"]\n",
        )?;
        fs::write(
            root.join("packages/shared/Cargo.toml"),
            "[package]\nname = \"shared\"\nversion = \"0.1.0\"\n",
        )?;
        fs::write(root.join("packages/shared/lib.rs"), "pub fn shared() {}\n")?;
        fs::write(
            root.join("go.work"),
            "go 1.23\n\nuse (\n ./services/a\n ./services/b\n)\n",
        )?;
        fs::write(
            root.join("services/a/go.mod"),
            "module example.test/a\n\ngo 1.23\n\nrequire example.test/b v1.0.0\n",
        )?;
        fs::write(
            root.join("services/b/go.mod"),
            "module example.test/b\n\ngo 1.23\n\nrequire example.test/a v1.0.0\n",
        )?;
        fs::write(root.join("services/a/a.go"), "package a\n")?;
        fs::write(root.join("services/b/b.go"), "package b\n")?;
        fs::write(
            root.join("package.json"),
            r#"{"name":"root-web","workspaces":["apps/*"]}"#,
        )?;
        fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"web-app","dependencies":{"shared-web":"workspace:*"}}"#,
        )?;
        fs::write(
            root.join("apps/web/src/index.ts"),
            "export const app = true;\n",
        )?;
        Ok(())
    }

    #[test]
    fn plan_discovers_nested_units_and_never_runs_package_managers() -> Result<()> {
        let root = tempfile::tempdir()?;
        polyglot_fixture(root.path())?;
        fs::create_dir_all(root.path().join(".depgraph/checkpoints"))?;
        fs::write(
            root.path().join(".depgraph/checkpoints/result.json"),
            "state must not enter inventory\n",
        )?;

        let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        assert_eq!(plan.repository_root, REPOSITORY_ROOT);
        assert!(plan.units.iter().any(|unit| {
            unit.adapter == AnalysisAdapter::Go && unit.kind == AnalysisUnitKind::GoModule
        }));
        assert!(plan.units.iter().any(|unit| {
            unit.adapter == AnalysisAdapter::Web && unit.kind == AnalysisUnitKind::WebProject
        }));
        assert!(plan.units.iter().any(|unit| {
            unit.adapter == AnalysisAdapter::Rust && unit.kind == AnalysisUnitKind::RustPackage
        }));
        assert!(
            !plan
                .units
                .iter()
                .flat_map(|unit| unit.source_paths.iter())
                .any(|path| path.starts_with(".depgraph/"))
        );
        assert!(
            plan.limitations
                .contains(&AnalysisPlanLimitation::PackageManagersNotExecuted)
        );
        assert!(
            plan.units
                .iter()
                .all(|unit| !unit.id.contains(root.path().to_string_lossy().as_ref()))
        );
        Ok(())
    }

    #[test]
    fn serialized_plan_satisfies_the_closed_schema() -> Result<()> {
        let root = tempfile::tempdir()?;
        polyglot_fixture(root.path())?;
        let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let schema: Value = serde_json::from_str(ANALYSIS_PLAN_SCHEMA)?;
        let validator = jsonschema::validator_for(&schema)?;
        let value = serde_json::to_value(plan)?;
        assert!(validator.is_valid(&value));
        Ok(())
    }

    #[test]
    fn discovery_is_checkout_path_independent_and_repeatable() -> Result<()> {
        let first = tempfile::tempdir()?;
        polyglot_fixture(first.path())?;
        let second = tempfile::tempdir()?;
        polyglot_fixture(second.path())?;
        let first_plan = discover_analysis_plan(first.path(), &Config::default(), &input())?;
        let second_plan = discover_analysis_plan(second.path(), &Config::default(), &input())?;
        assert_eq!(
            first_plan.repository_identity,
            second_plan.repository_identity
        );
        assert_eq!(first_plan.plan_id, second_plan.plan_id);
        assert_eq!(first_plan.digest()?, second_plan.digest()?);
        assert_eq!(
            first_plan
                .units
                .iter()
                .map(|unit| unit.id.clone())
                .collect::<Vec<_>>(),
            second_plan
                .units
                .iter()
                .map(|unit| unit.id.clone())
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn multiple_profiles_have_canonical_scoped_ids() -> Result<()> {
        let root = tempfile::tempdir()?;
        polyglot_fixture(root.path())?;
        let plan = discover_analysis_plan(
            root.path(),
            &Config::default(),
            &AnalysisPlanInput::new(["profile:z", "profile:a", "profile:z"], "worker"),
        )?;
        for unit in &plan.units {
            let scoped = unit.profile_scope.scoped_ids.clone();
            let mut sorted = scoped.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(scoped, sorted);
            assert_eq!(
                unit.profile_scope.definition_ids,
                ["profile:a", "profile:z"]
            );
        }
        assert_eq!(plan, plan.canonicalize()?);
        Ok(())
    }

    #[test]
    fn workspace_edges_and_go_cycle_are_retained_in_the_common_graph() -> Result<()> {
        let root = tempfile::tempdir()?;
        polyglot_fixture(root.path())?;
        let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        assert!(
            plan.units
                .iter()
                .flat_map(|unit| unit.dependency_references.iter())
                .any(
                    |reference| reference.kind == AnalysisDependencyKind::WorkspaceMember
                        && reference.resolution == AnalysisDependencyResolution::Resolved
                )
        );
        assert!(plan.dependency_groups.iter().any(|group| group.cyclic));
        Ok(())
    }

    #[test]
    fn go_work_replacements_override_member_replacements_and_preserve_cycles() -> Result<()> {
        let root = tempfile::tempdir()?;
        for directory in ["app", "workspace-target", "local", "independent"] {
            fs::create_dir_all(root.path().join(directory))?;
        }
        fs::write(
            root.path().join("go.work"),
            "go 1.26\n\nuse (\n ./app\n ./workspace-target\n)\n\nreplace (\n example.com/old v1.0.0 => ./workspace-target\n)\nreplace example.com/old => ./local\nreplace example.com/wild => ./workspace-target\n",
        )?;
        fs::write(
            root.path().join("app/go.mod"),
            "module example.com/app\n\ngo 1.26\n\nrequire (\n example.com/old v1.0.0\n example.com/wild v1.0.0\n)\n\nreplace (\n example.com/old => ../local\n example.com/wild => ../local\n)\n",
        )?;
        fs::write(
            root.path().join("workspace-target/go.mod"),
            "module example.com/workspace-target\n\ngo 1.26\n\nrequire example.com/app v1.0.0\n",
        )?;
        fs::write(
            root.path().join("local/go.mod"),
            "module example.com/local\n\ngo 1.26\n",
        )?;
        fs::write(
            root.path().join("independent/go.mod"),
            "module example.com/independent\n\ngo 1.26\n\nrequire (\n example.com/old v1.0.0\n example.com/app v1.0.0\n)\n\nreplace example.com/old => ../local\n",
        )?;
        fs::write(
            root.path().join("app/app.go"),
            "package app\n\nimport (\n _ \"example.com/old\"\n _ \"example.com/wild\"\n)\n",
        )?;
        fs::write(
            root.path().join("workspace-target/target.go"),
            "package target\n",
        )?;
        fs::write(root.path().join("local/local.go"), "package local\n")?;
        fs::create_dir_all(root.path().join("independent/subpkg"))?;
        fs::write(
            root.path().join("independent/independent.go"),
            "package independent\nimport _ \"example.com/independent/subpkg\"\n",
        )?;
        fs::write(
            root.path().join("independent/subpkg/helper.go"),
            "package subpkg\n",
        )?;

        let before = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let app = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/app")
            .expect("app module");
        let workspace_target = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/workspace-target")
            .expect("workspace replacement target");
        let local = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/local")
            .expect("module-local replacement target");
        let independent = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/independent")
            .expect("independent module");
        let replacement_refs = app
            .dependency_references
            .iter()
            .filter(|reference| reference.kind == AnalysisDependencyKind::LocalPath)
            .collect::<Vec<_>>();
        assert!(replacement_refs.iter().any(|reference| {
            reference.target_unit_id.as_deref() == Some(workspace_target.id.as_str())
                && reference.evidence_path.as_deref() == Some("go.work")
        }));
        assert!(
            !replacement_refs.iter().any(|reference| {
                reference.target_unit_id.as_deref() == Some(local.id.as_str())
            })
        );
        assert!(independent.dependency_references.iter().any(|reference| {
            reference.target_unit_id.as_deref() == Some(local.id.as_str())
                && reference.evidence_path.as_deref() == Some("independent/go.mod")
        }));
        assert!(independent.dependency_references.iter().any(|reference| {
            reference.specifier == "example.com/app"
                && reference.resolution == AnalysisDependencyResolution::External
        }));
        assert!(independent.dependency_references.iter().any(|reference| {
            reference.specifier == "example.com/independent/subpkg"
                && reference.resolution == AnalysisDependencyResolution::Resolved
        }));
        assert!(before.dependency_groups.iter().any(|group| {
            group.cyclic
                && group.unit_ids.contains(&app.id)
                && group.unit_ids.contains(&workspace_target.id)
        }));
        Ok(())
    }

    #[test]
    fn absolute_go_workspace_paths_are_kept_conservative() -> Result<()> {
        for path in ["/repo/app", "C:/repo/app", r"C:\repo\app"] {
            let workspace = parse_go_work_manifest("go.work", &format!("use {path}\n"))?;
            assert!(go_workspace_has_nonportable_paths(&workspace), "{path}");
        }
        let root = tempfile::tempdir()?;
        for directory in ["app", "replacement"] {
            fs::create_dir_all(root.path().join(directory))?;
        }
        let app_path = root.path().join("app");
        let replacement_path = root.path().join("replacement");
        let app_path = app_path.to_string_lossy().replace('\\', "/");
        let replacement_path = replacement_path.to_string_lossy().replace('\\', "/");
        fs::write(
            root.path().join("go.work"),
            format!(
                "go 1.26\nuse (\n {app_path}\n {replacement_path}\n)\nreplace example.com/old => {replacement_path}\n"
            ),
        )?;
        fs::write(
            root.path().join("app/go.mod"),
            "module example.com/app\n\ngo 1.26\nrequire example.com/old v1.0.0\n",
        )?;
        fs::write(
            root.path().join("replacement/go.mod"),
            "module example.com/replacement\n\ngo 1.26\n",
        )?;
        fs::write(root.path().join("app/app.go"), "package app\n")?;
        fs::write(
            root.path().join("replacement/replacement.go"),
            "package replacement\n",
        )?;

        let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let app = plan
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/app")
            .expect("app module");
        assert!(app.unknown_dependencies);
        assert!(app.dependency_references.iter().any(|reference| {
            reference.specifier == "go.work:nonportable-path"
                && reference.resolution == AnalysisDependencyResolution::Unknown
                && reference.evidence_path.as_deref() == Some("go.work")
        }));
        Ok(())
    }

    #[test]
    fn go_manifest_and_workspace_directives_accept_tab_separated_forms() -> Result<()> {
        let go_mod = parse_go_mod_manifest(
            "app/go.mod",
            "module\texample.test/app\n\ngo 1.26\nrequire\t(\n\texample.test/shared v1.0.0\n)\nreplace\t(\n\texample.test/shared => ./../shared\n)\n",
        )?;
        assert_eq!(go_mod.locator, "example.test/app");
        assert_eq!(go_mod.dependencies.len(), 1);
        assert_eq!(go_mod.go_replacements.len(), 1);

        let go_work = parse_go_work_manifest(
            "go.work",
            "go 1.26\nuse\t(\n\t./app\n)\nreplace\texample.test/shared => ./shared\n",
        )?;
        assert_eq!(go_work.workspace_members, vec!["./app"]);
        assert_eq!(go_work.go_replacements.len(), 1);
        Ok(())
    }

    /// Without a root go.work, the Go command resolves a sibling module only
    /// through a local replace directive; a matching module path alone is
    /// fetched from the module proxy. The planner must not hand such a sibling
    /// to the Go worker as part of the local closure (issue #538).
    #[test]
    fn sibling_go_modules_without_root_go_work_resolve_only_through_local_replace() -> Result<()> {
        let root = tempfile::tempdir()?;
        for directory in [
            "services/api",
            "services/shared/pkg",
            "services/replaced",
            "services/replacer",
            "nested",
        ] {
            fs::create_dir_all(root.path().join(directory))?;
        }
        // A nested go.work is not active for a scan rooted at the repository.
        fs::write(
            root.path().join("nested/go.work"),
            "go 1.26\n\nuse (\n ../services/api\n ../services/shared\n)\n",
        )?;
        fs::write(
            root.path().join("services/api/go.mod"),
            "module example.test/api\n\ngo 1.26\n\nrequire example.test/shared v0.0.0\n",
        )?;
        fs::write(
            root.path().join("services/api/api.go"),
            "package api\n\nimport _ \"example.test/shared/pkg\"\n",
        )?;
        fs::write(
            root.path().join("services/shared/go.mod"),
            "module example.test/shared\n\ngo 1.26\n",
        )?;
        fs::write(
            root.path().join("services/shared/pkg/pkg.go"),
            "package pkg\n",
        )?;
        fs::write(
            root.path().join("services/replaced/go.mod"),
            "module example.test/replaced\n\ngo 1.26\n",
        )?;
        fs::write(
            root.path().join("services/replaced/replaced.go"),
            "package replaced\n",
        )?;
        fs::write(
            root.path().join("services/replacer/go.mod"),
            "module example.test/replacer\n\ngo 1.26\n\nrequire example.test/replaced v0.0.0\n\nreplace example.test/replaced => ../replaced\n",
        )?;
        fs::write(
            root.path().join("services/replacer/replacer.go"),
            "package replacer\n\nimport _ \"example.test/replaced\"\n",
        )?;

        let plan = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let unit = |locator: &str| {
            plan.units
                .iter()
                .find(|unit| unit.locator == locator)
                .unwrap_or_else(|| panic!("{locator} module"))
        };
        let api = unit("example.test/api");
        let shared = unit("example.test/shared");
        let replacer = unit("example.test/replacer");
        let replaced = unit("example.test/replaced");

        for specifier in ["example.test/shared", "example.test/shared/pkg"] {
            let reference = api
                .dependency_references
                .iter()
                .find(|reference| reference.specifier == specifier)
                .unwrap_or_else(|| panic!("{specifier} reference"));
            assert_ne!(
                reference.resolution,
                AnalysisDependencyResolution::Resolved,
                "{specifier} must not resolve to a sibling without go.work or replace"
            );
            assert_eq!(reference.target_unit_id, None, "{specifier}");
        }
        assert!(!api.dependency_ids.contains(&shared.id));

        assert!(replacer.dependency_references.iter().any(|reference| {
            reference.specifier == "example.test/replaced"
                && reference.kind == AnalysisDependencyKind::LocalPath
                && reference.resolution == AnalysisDependencyResolution::Resolved
                && reference.target_unit_id.as_deref() == Some(replaced.id.as_str())
        }));
        assert!(replacer.dependency_ids.contains(&replaced.id));
        Ok(())
    }

    #[test]
    fn go_work_edit_invalidates_members_and_their_dependents() -> Result<()> {
        let root = tempfile::tempdir()?;
        for directory in ["app", "selected", "replacement-two"] {
            fs::create_dir_all(root.path().join(directory))?;
        }
        fs::write(
            root.path().join("go.work"),
            "go 1.26\nuse (\n ./app\n ./selected\n)\nreplace example.com/old => ./selected\n",
        )?;
        fs::write(
            root.path().join("app/go.mod"),
            "module example.com/app\n\ngo 1.26\nrequire example.com/old v1.0.0\n",
        )?;
        fs::write(
            root.path().join("selected/go.mod"),
            "module example.com/selected\n\ngo 1.26\nrequire example.com/app v1.0.0\n",
        )?;
        fs::write(
            root.path().join("replacement-two/go.mod"),
            "module example.com/replacement-two\n\ngo 1.26\nrequire example.com/app v1.0.0\n",
        )?;
        fs::write(root.path().join("app/app.go"), "package app\n")?;
        fs::write(
            root.path().join("selected/selected.go"),
            "package selected\n",
        )?;
        fs::write(
            root.path().join("replacement-two/replacement.go"),
            "package replacementtwo\n",
        )?;

        let before = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let app_id = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/app")
            .expect("app module")
            .id
            .clone();
        let before_app = before.unit(&app_id).expect("app module before edit");
        assert!(
            before_app
                .manifest_paths
                .iter()
                .any(|path| path == "go.work")
        );
        let before_app_manifest_fingerprint = before_app.manifest_fingerprint.clone();
        let target_id = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/selected")
            .expect("target module")
            .id
            .clone();
        let before_target_dependency_fingerprint = before
            .unit(&target_id)
            .expect("target module before edit")
            .dependency_fingerprint
            .clone();
        let target_two_id = before
            .units
            .iter()
            .find(|unit| unit.locator == "example.com/replacement-two")
            .expect("second target module")
            .id
            .clone();
        fs::write(
            root.path().join("go.work"),
            "go 1.26\nuse (\n ./app\n ./replacement-two\n)\nreplace example.com/old => ./replacement-two\n",
        )?;
        let after = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let after_app = after.unit(&app_id).expect("app module after edit");
        assert!(
            after_app
                .manifest_paths
                .iter()
                .any(|path| path == "go.work")
        );
        assert_ne!(
            after_app.manifest_fingerprint,
            before_app_manifest_fingerprint
        );
        assert_ne!(
            after
                .unit(&target_id)
                .expect("target module after edit")
                .dependency_fingerprint,
            before_target_dependency_fingerprint
        );
        let invalidation = after.invalidation_from(&before)?;
        let app_entry = invalidation
            .entries
            .iter()
            .find(|entry| entry.unit_id == app_id)
            .expect("changed app entry");
        assert!(
            app_entry
                .reasons
                .contains(&AnalysisInvalidationReason::ManifestChanged)
        );
        assert!(
            app_entry
                .reasons
                .contains(&AnalysisInvalidationReason::DependencyChanged)
        );
        let target_entry = invalidation
            .entries
            .iter()
            .find(|entry| entry.unit_id == target_id)
            .expect("dependent target entry");
        assert!(
            target_entry
                .reasons
                .contains(&AnalysisInvalidationReason::DependencyChanged)
        );
        let target_two_entry = invalidation
            .entries
            .iter()
            .find(|entry| entry.unit_id == target_two_id)
            .expect("dependent target entry");
        assert!(
            target_two_entry
                .reasons
                .contains(&AnalysisInvalidationReason::DependencyChanged)
        );
        Ok(())
    }

    #[test]
    fn source_and_unknown_dependency_changes_produce_explainable_invalidation() -> Result<()> {
        let root = tempfile::tempdir()?;
        polyglot_fixture(root.path())?;
        let before = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        fs::write(
            root.path().join("services/a/a.go"),
            "package a\n\nimport \"unknown.example/dep\"\n",
        )?;
        let after = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        let invalidation = after.invalidation_from(&before)?;
        assert!(!invalidation.invalidated_unit_ids.is_empty());
        assert!(
            invalidation
                .entries
                .iter()
                .flat_map(|entry| entry.reasons.iter())
                .any(|reason| *reason == AnalysisInvalidationReason::SourceChanged)
        );
        assert!(
            invalidation
                .entries
                .iter()
                .flat_map(|entry| entry.reasons.iter())
                .any(|reason| *reason == AnalysisInvalidationReason::UnknownDependency)
        );
        Ok(())
    }

    #[test]
    fn plan_analysis_units_ignores_store_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        polyglot_fixture(root.path())?;
        let store = root.path().join("outside-state/custom.json");
        fs::create_dir_all(store.parent().expect("store parent"))?;
        fs::write(&store, "store state v1")?;
        fs::write(format!("{}-wal", store.display()), "wal v1")?;
        fs::write(format!("{}-shm", store.display()), "shm v1")?;
        let first = plan_analysis_units(root.path(), &Config::default(), Some(&store))?;
        fs::write(&store, "store state v2")?;
        fs::write(format!("{}-wal", store.display()), "wal v2")?;
        fs::write(format!("{}-shm", store.display()), "shm v2")?;
        let second = plan_analysis_units(root.path(), &Config::default(), Some(&store))?;
        assert_eq!(first.input_digest, second.input_digest);
        assert_eq!(first.plan_id, second.plan_id);
        let sqlite_store = root.path().join("outside-state/custom.sqlite");
        let exclusions = store_exclusion_paths(root.path(), Some(&sqlite_store));
        assert!(exclusions.contains("outside-state/custom.sqlite"));
        assert!(exclusions.contains("outside-state/custom.sqlite-wal"));
        assert!(exclusions.contains("outside-state/custom.sqlite-shm"));
        Ok(())
    }

    #[test]
    fn malformed_input_fails_closed() {
        assert!(validate_repository_path("unit root", "../escape").is_err());
        assert!(
            AnalysisPlanInput::new(["profile"], "")
                .canonicalized()
                .is_err()
        );
    }
    #[test]
    fn installed_declaration_changes_invalidate_web_unit_context() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(
            root.path().join("package.json"),
            r#"{"name":"fixture","dependencies":{"library":"1.0.0"}}"#,
        )?;
        fs::write(
            root.path().join("index.ts"),
            "import { create } from 'library'; create().run();",
        )?;
        let package = root.path().join("node_modules/library");
        fs::create_dir_all(&package)?;
        fs::write(
            package.join("package.json"),
            r#"{"name":"library","version":"1.0.0","types":"index.d.ts"}"#,
        )?;
        fs::write(
            package.join("index.d.ts"),
            "export declare function create(): { run(): string };",
        )?;
        let before = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        fs::write(
            package.join("index.d.ts"),
            "export declare function create(): { run(): number };",
        )?;
        let after = discover_analysis_plan(root.path(), &Config::default(), &input())?;
        assert_ne!(before.input_fingerprint, after.input_fingerprint);
        for unit in before
            .units
            .iter()
            .filter(|unit| unit.adapter == AnalysisAdapter::Web)
        {
            let changed = after
                .units
                .iter()
                .find(|candidate| candidate.id == unit.id)
                .unwrap();
            assert_eq!(unit.source_fingerprint, changed.source_fingerprint);
            assert_ne!(unit.input_fingerprint, changed.input_fingerprint);
        }
        Ok(())
    }

    #[test]
    fn executable_unit_index_matches_most_specific_executable() {
        let make_unit = |id: &str, adapter: AnalysisAdapter, root: &str| AnalysisUnit {
            id: id.to_owned(),
            adapter,
            role: AnalysisUnitRole::Executable,
            kind: AnalysisUnitKind::WebProject,
            locator: id.to_owned(),
            unit_root: root.to_owned(),
            manifest_paths: Vec::new(),
            source_paths: Vec::new(),
            config_paths: Vec::new(),
            profile_scope: AnalysisProfileScope {
                definition_ids: Vec::new(),
                scoped_ids: Vec::new(),
                fingerprint: String::new(),
            },
            source_fingerprint: String::new(),
            manifest_fingerprint: String::new(),
            config_fingerprint: String::new(),
            profile_fingerprint: String::new(),
            analyzer_fingerprint: String::new(),
            dependency_fingerprint: String::new(),
            input_fingerprint: String::new(),
            dependency_ids: Vec::new(),
            dependent_ids: Vec::new(),
            dependency_references: Vec::new(),
            unknown_dependencies: false,
            witness_neutral: Derived::default(),
            checkpoint_parts: Derived::default(),
        };
        let units = vec![
            make_unit("web:root-z", AnalysisAdapter::Web, "."),
            make_unit("web:root-a", AnalysisAdapter::Web, "."),
            make_unit("web:single-char", AnalysisAdapter::Web, "a"),
            make_unit("web:app", AnalysisAdapter::Web, "apps/web"),
            make_unit("web:app-admin", AnalysisAdapter::Web, "apps/web-admin"),
            make_unit("web:app-nested", AnalysisAdapter::Web, "apps/web/nested"),
            make_unit("go:single-char", AnalysisAdapter::Go, "g"),
        ];
        let index = ExecutableUnitIndex::new(&units);
        let paths = [
            "index.ts",
            "a/file.ts",
            "a",
            "ab/file.ts",
            "apps/web/index.ts",
            "apps/web",
            "apps/web-admin/index.ts",
            "apps/web/nested/page.ts",
            "g/main.go",
            ".",
        ];
        assert_eq!(paths.len(), 10);
        for path in paths {
            for adapter in [
                AnalysisAdapter::Web,
                AnalysisAdapter::Go,
                AnalysisAdapter::Rust,
            ] {
                let indexed = index.lookup(path, adapter).map(|unit| unit.id.as_str());
                let reference =
                    most_specific_executable(path, adapter, &units).map(|unit| unit.id.as_str());
                assert_eq!(
                    indexed, reference,
                    "mismatch for path={path:?} adapter={adapter:?}"
                );
            }
        }
        // Specifically confirm length-1 root vs "." ambiguity yields None.
        assert_eq!(index.lookup("a/file.ts", AnalysisAdapter::Web), None);
        // Confirm same-root tie-breaking chooses lexicographically smaller id.
        assert_eq!(
            index
                .lookup("index.ts", AnalysisAdapter::Web)
                .map(|u| u.id.as_str()),
            Some("web:root-a")
        );
        // Confirm single-char root without "." returns that unit.
        assert_eq!(
            index
                .lookup("g/main.go", AnalysisAdapter::Go)
                .map(|u| u.id.as_str()),
            Some("go:single-char")
        );
    }
}
