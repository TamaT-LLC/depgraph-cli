use crate::{
    ADAPTER_VERSION, CARGO_BASELINE_COMMIT, EXTRACTOR, RUST_ANALYZER_CRATE_VERSION,
    RUST_ANALYZER_REVISION, RUST_ANALYZER_SALSA_VERSION, RUST_HIR_INTEGRATION_POLICY,
    RUST_SYSROOT_COMPONENT_VERSION, RUST_SYSROOT_CONTRACT_VERSION, RUST_SYSROOT_SOURCE_LAYOUT,
    RUST_TOOLCHAIN_BASELINE, RUSTC_BASELINE_COMMIT,
    hir_project::{
        CUSTOM_CFG_UNSET, CfgPredicate, HirProjectMode, HirProjectProfile, HirSyntaxFacts,
        InventorySource, PACKAGE_CFG_UNDETERMINED, ProjectModelError, ProjectModelErrorKind,
        ProjectModelIssue, ReferencedFile, SafeProjectModel, TARGET_KIND_UNSUPPORTED,
        build_safe_project_model_with_sysroot_owned, declares_requested_feature,
        package_index_of_crate,
    },
    hir_semantic::{
        SemanticCrateContext, SemanticDelta, extract_semantic_delta,
        hir_evidence_property_defaults, properties,
    },
    hir_sysroot::{AttestedSysroot, RUST_SYSROOT_ROOT_ENV, load_attested_sysroot},
    manifest::{
        Dependency, ManifestDocument, Package, expanded_features, normalize_path, slash_path,
    },
    repository_inventory::RepositoryInventory,
    source::{
        CallOccurrenceKey, Occurrence, SourceSpan, TypeUseOccurrenceKey, collect_occurrences,
    },
    toolchain::{
        RustToolchainSelection, TOOLCHAIN_REMEDIATION, TOOLCHAIN_SELECTION_CONTRACT,
        ToolchainProbeStatus, probe_rust_toolchain,
    },
    workspaces::{CargoWorkspaces, PRIMARY_WORKSPACE_INDEX, resolve_cargo_workspaces},
};
use anyhow::{Context, Result, bail};
use depgraph_protocol::{
    CompletenessLevel, Condition, Coverage, DependencySite, Diagnostic, DiagnosticSeverity,
    Evidence, EvidenceKind, EvidencePropertyDefaults, GraphEdge, GraphNode, Phase, Precision,
    Profile, Properties, ResolutionStatus, StableIdInput, apply_evidence_property_defaults,
    parallel::{both, map_long},
    read_confined_text, stable_id, stable_id_from_value,
    validate_semantic_graph_maps_with_shared_site_evidence,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque, btree_map::Entry},
    ffi::OsStr,
    fs,
    path::{Component, Path, PathBuf},
    time::Instant,
};
use walkdir::{DirEntry, WalkDir};

const UNLISTED_PACKAGE_REASON: &str = "the package is below a Cargo workspace that neither lists nor excludes it, so it was not analyzed";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileCoverage {
    pub path: String,
    pub discovered_sites: u64,
    pub emitted_sites: u64,
    pub skipped: bool,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub root: String,
    pub profile: Profile,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub sites: Vec<DependencySite>,
    pub diagnostics: Vec<Diagnostic>,
    pub files: Vec<FileCoverage>,
    pub coverage: Coverage,
    pub performance: Vec<ScanPhaseMetric>,
    /// Evidence properties left out of every matching evidence item of this
    /// result. Empty in the results of [`scan`] and [`scan_with_options`];
    /// see [`scan_with_options_for_emit`].
    pub evidence_property_defaults: Vec<EvidencePropertyDefaults>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanPhaseMetric {
    pub phase: String,
    pub duration_ms: u64,
    pub items: u64,
    pub bytes: u64,
}

/// What a scan keeps of the syntax of one source file. The tree itself is
/// dropped first, so a scan never holds more than one tree per thread.
#[derive(Default)]
struct SourceSyntax {
    parsed: bool,
    parse_error: Option<String>,
    hir_facts: Option<HirSyntaxFacts>,
    no_std: bool,
    no_implicit_prelude: bool,
    occurrences: Vec<Occurrence>,
}

impl SourceSyntax {
    fn of(source: &str) -> Self {
        let facts = match syn::parse_file(source) {
            Ok(syntax) => {
                let mut occurrences = collect_occurrences(&syntax);
                occurrences.shrink_to_fit();
                Self {
                    parsed: true,
                    parse_error: None,
                    hir_facts: Some(HirSyntaxFacts::extract(&syntax)),
                    no_std: syntax_mentions_attribute(&syntax, "no_std"),
                    no_implicit_prelude: syntax_mentions_attribute(&syntax, "no_implicit_prelude"),
                    occurrences,
                }
            }
            Err(error) => Self {
                parse_error: Some(error.to_string()),
                hir_facts: Some(HirSyntaxFacts::ParseError),
                ..Self::default()
            },
        };
        // proc-macro2 keeps a per-thread copy of every parsed source for
        // span locations. Occurrences store plain line/column spans, and
        // the tree holding proc-macro2 spans is gone, so the copy is dead.
        proc_macro2::extra::invalidate_current_thread_spans();
        facts
    }
}

struct SourceUnit {
    rel_path: String,
    package_index: Option<usize>,
    text: Option<String>,
    /// Pre-extracted cfg predicates and crate-root sysroot facts collected
    /// during the initial `syn::parse_file` pass so HIR project building does
    /// not re-parse every file.
    hir_syntax_facts: Option<HirSyntaxFacts>,
    parsed: bool,
    no_std: bool,
    no_implicit_prelude: bool,
    occurrences: Vec<Occurrence>,
}

fn source_content_hash(source: &str) -> String {
    use std::fmt::Write as _;

    let digest = Sha256::digest(source.as_bytes());
    let mut output = String::from("sha256:");
    for byte in digest {
        write!(&mut output, "{byte:02x}").expect("writing a digest to String cannot fail");
    }
    output
}

fn ordered_string_digest<'a>(values: impl Iterator<Item = &'a str>) -> String {
    use std::fmt::Write as _;

    let mut hasher = Sha256::new();
    for value in values {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let mut output = String::from("sha256:");
    for byte in hasher.finalize() {
        write!(&mut output, "{byte:02x}").expect("writing a digest to String cannot fail");
    }
    output
}

fn ordered_path_counts_digest(path_counts: &BTreeMap<String, u64>) -> String {
    use std::fmt::Write as _;

    let mut hasher = Sha256::new();
    for (path, count) in path_counts {
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(count.to_be_bytes());
    }
    let mut output = String::from("sha256:");
    for byte in hasher.finalize() {
        write!(&mut output, "{byte:02x}").expect("writing a digest to String cannot fail");
    }
    output
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleContext {
    scope: String,
    path: Vec<String>,
}

/// Where rustc searches for the files of the modules that a file declares.
/// It depends on how the file itself was loaded, not only on its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum ChildModuleDirectory {
    /// Beside the file: a crate root, an `x/mod.rs`, or a file that a `#[path]`
    /// attribute names.
    Beside,
    /// In the directory named after the file: an `x.rs` that `mod x;` names.
    NamedAfterFile,
}

struct ModuleFileCandidate {
    rel_path: String,
    child_directory: ChildModuleDirectory,
}

/// An out-of-line `mod` declaration that names an inventoried file.
struct ModuleFileEdge {
    file: ModuleFileCandidate,
    /// Path of the declared module within the declaring file's module.
    module_path: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleKey {
    package_index: usize,
    scope: String,
    path: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SyntaxTypeKey {
    package_index: usize,
    scope: String,
    path: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct SyntaxTypeCandidate {
    node: GraphNode,
    condition: Condition,
}

#[derive(Clone, Copy, Debug)]
struct RustPreludePolicy {
    implicit: bool,
    std: bool,
}

impl Default for RustPreludePolicy {
    fn default() -> Self {
        Self {
            implicit: true,
            std: true,
        }
    }
}

#[derive(Clone, Debug)]
struct TargetResolution {
    target_ids: Vec<String>,
    status: ResolutionStatus,
    precision: Precision,
    reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SyntaxImportBinding {
    local_name: String,
    target_specifier: String,
    inline_ancestors: Vec<String>,
    condition: Condition,
    span: SourceSpan,
}

/// The names a module binds at module scope, for following the `pub use`
/// re-exports of a `use` path to the module that holds the item (#622).
#[derive(Debug, Default)]
struct ModuleBindings {
    /// Every name the module binds itself: items of any visibility, private
    /// `use` imports, and `extern crate` names. Such a name shadows a glob.
    local: BTreeSet<String>,
    /// Items with a visibility other than private, which a glob re-export of
    /// the module can see.
    visible: BTreeSet<String>,
    /// `pub use` / `pub(crate) use` leaves at module scope that bind a name.
    named_reexports: Vec<ModuleReexport>,
    /// Glob `use` leaves at module scope, public or private.
    globs: Vec<ModuleGlob>,
    /// A macro invocation at module scope may define items that the index
    /// does not see, and such an item would shadow a glob.
    opaque_items: bool,
}

#[derive(Clone, Debug)]
struct ModuleReexport {
    /// The name the re-export binds.
    name: String,
    target_specifier: String,
    path: String,
    span: SourceSpan,
}

#[derive(Clone, Debug)]
struct ModuleGlob {
    /// `pub use path::*`; a private `use path::*` is only visible to the
    /// module itself and its descendants.
    public: bool,
    target_specifier: String,
    path: String,
    span: SourceSpan,
}

/// One `use` leaf that a `use` path was followed through.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReexportHop {
    path: String,
    line: u32,
    target_specifier: String,
}

impl ReexportHop {
    fn new(path: &str, span: SourceSpan, target_specifier: &str) -> Self {
        Self {
            path: path.to_owned(),
            line: span.start_line,
            target_specifier: target_specifier.to_owned(),
        }
    }
}

/// How a module binds a name, found by following its re-exports.
#[derive(Debug)]
enum ReexportLookup {
    /// The module that holds the name, and the re-exports followed to reach
    /// it from the module that was asked.
    Found(ModuleKey, Vec<ReexportHop>),
    /// The module is not proven to bind the name (only for glob probes).
    NotFound,
    /// The module binds the name, but where the item lives cannot be decided
    /// without guessing: several bindings, an ambiguous glob, or a target the
    /// syntax index does not know.
    Undecided,
    /// The chain is cyclic, deeper than `MAX_REEXPORT_CHAIN_DEPTH`, or took
    /// more than `MAX_REEXPORT_LOOKUP_STEPS` lookups.
    Abort,
}

/// The longest chain of `pub use` leaves followed from one `use` path.
const MAX_REEXPORT_CHAIN_DEPTH: usize = 8;
/// The most module lookups one `use` path may spend on glob probes and
/// re-exports, so that modules with many globs stay linear in practice.
const MAX_REEXPORT_LOOKUP_STEPS: usize = 256;

#[derive(Debug)]
struct AggregatedDiagnostic {
    severity: DiagnosticSeverity,
    code: String,
    message: String,
    site_kind: String,
    resolution_class: String,
    remediation: String,
    occurrence_count: u64,
    path_counts: BTreeMap<String, u64>,
    site_evidence: BTreeMap<String, Evidence>,
}

pub(crate) type OccurrenceIndex<'a> = BTreeMap<&'a str, &'a [Occurrence]>;

type SemanticExtractor = for<'a> fn(
    &SafeProjectModel,
    &BTreeMap<String, SemanticCrateContext>,
    &OccurrenceIndex<'a>,
    &str,
) -> Result<SemanticDelta>;

const RUST_RELEASE_GATE_ENV: &str = "DEPGRAPH_RUST_RELEASE_GATE";
const RELEASE_GATE_PENDING: &str = "release-gate-pending";
const RELEASE_GATE_VERIFIED: &str = "release-gate-verified";
const MEMORY_BUDGET_REMEDIATION: &str =
    "raise [scan] max_worker_memory_bytes in .depgraph.toml to restore HIR analysis";

#[derive(Debug)]
struct State {
    root: PathBuf,
    repository_identity: String,
    profile: Profile,
    nodes: BTreeMap<String, GraphNode>,
    edges: BTreeMap<String, GraphEdge>,
    sites: BTreeMap<String, DependencySite>,
    diagnostics: BTreeMap<String, Diagnostic>,
    aggregated_diagnostics: BTreeMap<String, AggregatedDiagnostic>,
    files: BTreeMap<String, FileCoverage>,
    package_nodes: BTreeMap<usize, String>,
    file_nodes: BTreeMap<String, String>,
    module_nodes: BTreeMap<ModuleKey, BTreeSet<String>>,
    /// File nodes holding the items of each statically known module: the
    /// crate root file, the file an out-of-line `mod` declaration resolves
    /// to, or the file that contains an inline `mod` block.
    module_body_files: BTreeMap<ModuleKey, BTreeSet<String>>,
    /// Module-scope bindings of each statically known module (#622).
    module_bindings: BTreeMap<ModuleKey, ModuleBindings>,
    /// Source-phase edges of each syntax dependency site, so that a site's
    /// edges are found without scanning every edge of the graph.
    syntax_site_edges: BTreeMap<String, BTreeSet<String>>,
    syntax_type_nodes: BTreeMap<SyntaxTypeKey, Vec<SyntaxTypeCandidate>>,
    rust_prelude_policies: BTreeMap<usize, RustPreludePolicy>,
    /// The modules that each file is, and how each of them loads the file. One
    /// file can be both a crate root and the `x.rs` of a `mod x;`.
    source_module_contexts:
        BTreeMap<(usize, String), BTreeMap<ModuleContext, BTreeSet<ChildModuleDirectory>>>,
    dependency_resolutions: BTreeMap<(usize, String), TargetResolution>,
    semantic_type_use_occurrences: BTreeSet<TypeUseOccurrenceKey>,
    semantic_call_occurrences: BTreeSet<CallOccurrenceKey>,
    unsupported_syntax: u64,
    reasons: BTreeSet<String>,
    /// Set when the scan runs without the HIR backend on request.
    hir_skip: Option<&'static HirSkipRecord>,
    rust_release_gate: &'static str,
    inventory: Option<RepositoryInventory>,
}

/// Selects whether the worker runs the rust-analyzer HIR backend.
///
/// `SyntaxOnly` is requested by the core only after a full-mode attempt
/// exceeded the worker memory budget: it keeps every static syntax step
/// (including the confined `cargo metadata` call) and skips loading the HIR
/// project model, which is what dominates worker memory on large workspaces.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HirMode {
    #[default]
    Full,
    /// The full analysis exceeded the worker memory budget.
    SyntaxOnly,
    /// The full analysis ended the worker process, for example by a
    /// rust-analyzer panic.
    SyntaxOnlyAfterExit,
}

/// How a scan without the HIR backend records its cause.
#[derive(Clone, Copy, Debug)]
struct HirSkipRecord {
    enable_gate: &'static str,
    reason: &'static str,
    diagnostic_code: &'static str,
    cause: &'static str,
    remediation: &'static str,
}

const MEMORY_BUDGET_SKIP: HirSkipRecord = HirSkipRecord {
    enable_gate: "memory-budget-syntax-only",
    reason: "rust-hir-memory-budget",
    diagnostic_code: "RUST_HIR_MEMORY_BUDGET_SYNTAX_ONLY",
    cause: "a full analysis exceeded the worker memory budget",
    remediation: MEMORY_BUDGET_REMEDIATION,
};

const WORKER_EXIT_SKIP: HirSkipRecord = HirSkipRecord {
    enable_gate: "worker-exit-syntax-only",
    reason: "rust-hir-worker-exit",
    diagnostic_code: "RUST_HIR_WORKER_EXIT_SYNTAX_ONLY",
    cause: "a full analysis ended the worker abnormally",
    remediation: "report the crash to depgraph with the Rust code that it analyzes",
};

impl HirMode {
    fn skip_record(self) -> Option<&'static HirSkipRecord> {
        match self {
            Self::Full => None,
            Self::SyntaxOnly => Some(&MEMORY_BUDGET_SKIP),
            Self::SyntaxOnlyAfterExit => Some(&WORKER_EXIT_SKIP),
        }
    }
}

pub fn scan(root: &Path) -> Result<ScanResult> {
    scan_with_semantic_extractor(root, extract_semantic_delta)
}

pub fn scan_with_inventory_file(root: &Path, inventory_file: &Path) -> Result<ScanResult> {
    scan_with_options(root, Some(inventory_file), HirMode::Full)
}

pub fn scan_with_options(
    root: &Path,
    inventory_file: Option<&Path>,
    hir_mode: HirMode,
) -> Result<ScanResult> {
    let inventory = inventory_file.map(RepositoryInventory::read).transpose()?;
    scan_with_inventory_and_semantic_extractor(root, inventory, extract_semantic_delta, hir_mode)
}

fn scan_with_semantic_extractor(
    root: &Path,
    semantic_extractor: SemanticExtractor,
) -> Result<ScanResult> {
    scan_with_inventory_and_semantic_extractor(root, None, semantic_extractor, HirMode::Full)
}

/// Scans like [`scan_with_options`], but keeps the evidence compact:
///
/// - Every site-linked edge shares the evidence of its dependency site: such
///   an edge has empty `evidence` and the site's evidence applies to it.
/// - Properties that every evidence item of one extractor carries with the
///   same value are left out of the items and listed once in
///   [`ScanResult::evidence_property_defaults`].
///
/// This is the worker binary's form. Holding a second copy of each site's
/// evidence on its edges, and the shared properties on every item, took about
/// a third of the worker heap on a large workspace (#578). Pass the result to
/// [`crate::write_ndjson`], [`crate::write_events`] or [`crate::emit_events`],
/// which restore both as they emit each event, so the event stream is the same
/// as for [`scan_with_options`]. [`crate::write_compact_ndjson`] instead keeps
/// both out of the stream with the `compact-evidence-v1` encoding.
pub fn scan_with_options_for_emit(
    root: &Path,
    inventory_file: Option<&Path>,
    hir_mode: HirMode,
) -> Result<ScanResult> {
    let inventory = inventory_file.map(RepositoryInventory::read).transpose()?;
    scan_with_shared_site_evidence(root, inventory, extract_semantic_delta, hir_mode)
}

fn scan_with_inventory_and_semantic_extractor(
    root: &Path,
    inventory: Option<RepositoryInventory>,
    semantic_extractor: SemanticExtractor,
    hir_mode: HirMode,
) -> Result<ScanResult> {
    let mut result = scan_with_shared_site_evidence(root, inventory, semantic_extractor, hir_mode)?;
    result.expand_evidence();
    Ok(result)
}

fn scan_with_shared_site_evidence(
    root: &Path,
    inventory: Option<RepositoryInventory>,
    semantic_extractor: SemanticExtractor,
    hir_mode: HirMode,
) -> Result<ScanResult> {
    let total_started = Instant::now();
    let root = root
        .canonicalize()
        .with_context(|| format!("canonicalize scan root {}", root.display()))?;
    if !root.is_dir() {
        bail!("scan root is not a directory: {}", root.display());
    }
    let discovery_started = Instant::now();
    let toolchain_probe = probe_rust_toolchain(&root);
    let declared_toolchain = declared_rust_toolchain(&root, &root);
    let hir_toolchain_status = match &declared_toolchain {
        RustToolchainDeclaration::Valid { channel, .. } if !is_rust_release_channel(channel) => {
            ToolchainProbeStatus::Unsupported
        }
        RustToolchainDeclaration::Invalid { .. } => ToolchainProbeStatus::Unsupported,
        RustToolchainDeclaration::Absent | RustToolchainDeclaration::Valid { .. } => {
            toolchain_probe.status()
        }
    };
    let toolchain_remediation =
        rust_hir_toolchain_remediation(&declared_toolchain, hir_toolchain_status);

    let DiscoveredManifests {
        documents,
        failures: discovery_failures,
        walked_rust_sources,
    } = discover_manifests(&root, inventory.as_ref())?;
    let cargo =
        resolve_cargo_workspaces(&root, &documents, toolchain_probe.commands(), |document| {
            cargo_ancestor_manifest_failed(&root, document, &discovery_failures)
        });
    let packages = &cargo.packages;
    let profile = rust_profile(
        &cargo,
        &toolchain_probe,
        hir_toolchain_status,
        declared_toolchain.channel(),
        declared_toolchain.status(),
        toolchain_remediation.as_deref(),
    );
    let mut state = State::new(
        root.clone(),
        cargo.repository_identity.clone(),
        profile,
        inventory,
    );
    let mut performance = vec![ScanPhaseMetric {
        phase: "rust_discovery_metadata".into(),
        duration_ms: elapsed_ms(discovery_started),
        items: (documents.len() + packages.len()) as u64,
        bytes: 0,
    }];

    state.record_toolchain_declaration(&declared_toolchain, hir_toolchain_status);
    match hir_toolchain_status {
        ToolchainProbeStatus::Compatible => state.add_diagnostic(
            DiagnosticSeverity::Info,
            "RUST_HIR_SCAFFOLD_READY",
            &format!(
                "rust-analyzer {RUST_ANALYZER_CRATE_VERSION} ({RUST_ANALYZER_REVISION}) is pinned and the Rust {RUST_TOOLCHAIN_BASELINE} probe passed; inventory-only HIR definition graph extraction is available"
            ),
            None,
            None,
            "rust-hir-scaffold-ready",
        ),
        ToolchainProbeStatus::Unsupported | ToolchainProbeStatus::Unavailable => {
            state.reasons.insert("rust-hir-unsupported".into());
            let reason = declared_toolchain
                .rejection_reason()
                .or_else(|| toolchain_probe.reason().map(str::to_owned))
                .unwrap_or_else(|| "the verified Rust toolchain pair is unavailable".into());
            let remediation = toolchain_remediation
                .as_deref()
                .unwrap_or("keep the explicit syntax fallback");
            state.add_diagnostic(
                DiagnosticSeverity::Warning,
                "RUST_HIR_TOOLCHAIN_UNSUPPORTED",
                &format!(
                    "{reason}; HIR remains disabled and syntax analysis continues; remediation: {remediation}"
                ),
                declared_toolchain.path(),
                None,
                &format!("rust-hir-toolchain:{}", hir_toolchain_status.as_str()),
            );
        }
    }

    for document in &cargo.documents {
        state.ensure_file_coverage(&document.rel_path);
    }
    for (lock_path, failure) in &cargo.lockfiles {
        state.ensure_file_coverage(lock_path);
        if let Some(failure) = failure {
            state.mark_file_skipped(&failure.path, &failure.reason);
            state.unsupported_syntax += 1;
            state.add_diagnostic(
                DiagnosticSeverity::Error,
                failure.code,
                &failure.reason,
                Some(&failure.path),
                None,
                &failure.path,
            );
        }
    }
    for failure in discovery_failures {
        state.mark_file_skipped(&failure.path, &failure.reason);
        state.unsupported_syntax += 1;
        state.add_diagnostic(
            DiagnosticSeverity::Error,
            "RUST_MANIFEST_PARSE",
            &failure.reason,
            Some(&failure.path),
            None,
            &failure.path,
        );
    }

    state.add_diagnostic(
        DiagnosticSeverity::Info,
        "SAFE_SCAN",
        "Rust source, build scripts, and procedural macros were not executed",
        None,
        None,
        "safe-scan",
    );
    for workspace in &cargo.workspaces {
        let manifest_path = Some(workspace.manifest_path.as_str());
        if workspace.metadata_succeeded {
            state.add_diagnostic(
                DiagnosticSeverity::Info,
                "CARGO_METADATA_FROZEN",
                "cargo metadata completed against a confined input mirror with frozen, offline, no-deps settings",
                manifest_path,
                None,
                "cargo-metadata-success",
            );
        } else {
            state.reasons.insert("cargo-metadata-fallback".into());
            state.add_diagnostic(
                DiagnosticSeverity::Warning,
                "CARGO_METADATA_FALLBACK",
                "confined cargo metadata --frozen --offline was unavailable; static manifest parsing was used",
                manifest_path,
                None,
                "cargo-metadata-fallback",
            );
            state.record_missing_crate_graph(&workspace.manifest_path);
        }
    }
    for document in &cargo.unlisted_documents {
        state.mark_file_skipped(&document.rel_path, UNLISTED_PACKAGE_REASON);
        state.add_diagnostic(
            DiagnosticSeverity::Warning,
            "CARGO_PACKAGE_NOT_IN_WORKSPACE",
            &format!(
                "{UNLISTED_PACKAGE_REASON}; add the package to `members` or `exclude` of the workspace, or exclude its directory from the scan"
            ),
            Some(&document.rel_path),
            None,
            "cargo-package-not-in-workspace",
        );
    }
    if cargo.workspaces.is_empty() {
        state.reasons.insert("manifest-not-found".into());
        state.add_diagnostic(
            DiagnosticSeverity::Warning,
            "CARGO_MANIFEST_NOT_FOUND",
            "No Cargo.toml was found; standalone Rust files were scanned",
            None,
            None,
            "manifest-not-found",
        );
    }

    let syntax_started = Instant::now();
    let workspace_node = state.add_workspace_node()?;
    state.add_packages(packages, &workspace_node)?;
    let mut sources = state.discover_sources(&cargo, walked_rust_sources)?;
    state.add_targets(packages)?;
    state.add_manifest_dependencies(&cargo)?;
    state.add_unexecuted_build_capabilities(packages)?;
    state.index_modules(packages, &sources)?;
    state.index_module_bindings(&sources);
    state.index_syntax_types(packages, &sources)?;
    let source_bytes = sources
        .iter()
        .filter_map(|source| source.text.as_ref())
        .map(|source| source.len() as u64)
        .sum();
    performance.push(ScanPhaseMetric {
        phase: "rust_syntax_graph".into(),
        duration_ms: elapsed_ms(syntax_started),
        items: sources.len() as u64,
        bytes: source_bytes,
    });
    let hir_project_started = Instant::now();
    let hir_model =
        state.build_hir_project_model(&cargo, &mut sources, hir_toolchain_status, hir_mode);
    let hir_project_items = hir_model
        .as_ref()
        .map(|model| {
            (model.snapshot().files.len()
                + model.snapshot().crates.len()
                + model.snapshot().sysroot_crates.len()) as u64
        })
        .unwrap_or_default();
    if let Some(model) = hir_model.as_ref() {
        performance.extend(model.performance().iter().map(|metric| ScanPhaseMetric {
            phase: metric.phase.into(),
            duration_ms: metric.duration_ms,
            items: metric.items,
            bytes: metric.bytes,
        }));
    }
    performance.push(ScanPhaseMetric {
        phase: "rust_hir_project_model".into(),
        duration_ms: elapsed_ms(hir_project_started),
        items: hir_project_items,
        bytes: source_bytes,
    });
    if let Some(model) = hir_model {
        let hir_semantic_started = Instant::now();
        state.extract_hir_semantics(packages, &sources, model, semantic_extractor);
        let semantic_items = state
            .profile
            .properties
            .get("rust_hir_semantic_site_count")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        performance.push(ScanPhaseMetric {
            phase: "rust_hir_semantic".into(),
            duration_ms: elapsed_ms(hir_semantic_started),
            items: semantic_items,
            bytes: 0,
        });
    }
    let source_finish_started = Instant::now();
    state.extract_source_dependencies(packages, &sources)?;
    let mut result = state.finish()?;
    performance.push(ScanPhaseMetric {
        phase: "rust_source_graph_finalize".into(),
        duration_ms: elapsed_ms(source_finish_started),
        items: (result.nodes.len() + result.edges.len() + result.sites.len()) as u64,
        bytes: 0,
    });
    performance.push(ScanPhaseMetric {
        phase: "rust_worker_total".into(),
        duration_ms: elapsed_ms(total_started),
        items: (result.nodes.len()
            + result.edges.len()
            + result.sites.len()
            + result.diagnostics.len()
            + result.files.len()) as u64,
        bytes: source_bytes,
    });
    result.performance = performance;
    Ok(result)
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

impl ScanResult {
    /// Restores the full evidence of every item, as [`crate::write_events`]
    /// emits it: applies [`Self::evidence_property_defaults`] and gives every
    /// site-linked edge that shares its site's evidence its own copy.
    pub(crate) fn expand_evidence(&mut self) {
        let defaults = std::mem::take(&mut self.evidence_property_defaults);
        for site in &mut self.sites {
            apply_evidence_property_defaults(&defaults, &mut site.evidence);
        }
        for edge in &mut self.edges {
            apply_evidence_property_defaults(&defaults, &mut edge.evidence);
        }
        for diagnostic in &mut self.diagnostics {
            apply_evidence_property_defaults(&defaults, &mut diagnostic.evidence);
        }
        let site_evidence: HashMap<&str, &Vec<Evidence>> = self
            .sites
            .iter()
            .map(|site| (site.id.as_str(), &site.evidence))
            .collect();
        for edge in &mut self.edges {
            if edge.evidence.is_empty()
                && let Some(evidence) = edge
                    .site_id
                    .as_deref()
                    .and_then(|site_id| site_evidence.get(site_id))
            {
                edge.evidence.clone_from(evidence);
            }
        }
    }
}

/// Sizes of a semantic delta, recorded before the delta is merged.
struct SemanticDeltaCounts {
    node_count: u64,
    relation_count: u64,
    site_count: u64,
    call_site_count: u64,
}

impl SemanticDeltaCounts {
    fn of(delta: &SemanticDelta) -> Self {
        Self {
            node_count: delta.nodes.len() as u64,
            relation_count: delta.edges.len() as u64,
            site_count: delta.sites.len() as u64,
            call_site_count: delta
                .sites
                .iter()
                .filter(|site| site.kind == "call")
                .count() as u64,
        }
    }
}

/// Keys a semantic merge inserted, so that a failed merge can be undone.
#[derive(Default)]
struct SemanticMergeUndo {
    nodes: Vec<String>,
    edges: Vec<String>,
    sites: Vec<String>,
    site_files: Vec<String>,
}

impl State {
    fn new(
        root: PathBuf,
        repository_identity: String,
        profile: Profile,
        inventory: Option<RepositoryInventory>,
    ) -> Self {
        Self {
            root,
            repository_identity,
            profile,
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            sites: BTreeMap::new(),
            diagnostics: BTreeMap::new(),
            aggregated_diagnostics: BTreeMap::new(),
            files: BTreeMap::new(),
            package_nodes: BTreeMap::new(),
            file_nodes: BTreeMap::new(),
            module_nodes: BTreeMap::new(),
            module_body_files: BTreeMap::new(),
            module_bindings: BTreeMap::new(),
            syntax_site_edges: BTreeMap::new(),
            syntax_type_nodes: BTreeMap::new(),
            rust_prelude_policies: BTreeMap::new(),
            source_module_contexts: BTreeMap::new(),
            dependency_resolutions: BTreeMap::new(),
            semantic_type_use_occurrences: BTreeSet::new(),
            semantic_call_occurrences: BTreeSet::new(),
            unsupported_syntax: 0,
            reasons: BTreeSet::new(),
            hir_skip: None,
            rust_release_gate: configured_rust_release_gate(),
            inventory,
        }
    }

    fn finish(mut self) -> Result<ScanResult> {
        self.flush_aggregated_diagnostics();
        let fallback_summary = syntax_fallback_summary(
            self.sites.values(),
            &hir_required_remediation(self.hir_skip, &self.profile.properties),
        );
        let summary_count = |class: &str| {
            fallback_summary
                .get("resolution_class_counts")
                .and_then(|counts| counts.get(class))
                .and_then(Value::as_u64)
                .unwrap_or_default()
        };
        let summary_id = self.id(
            "diagnostic",
            None,
            None,
            Some(&self.profile.id),
            "RUST_SYNTAX_FALLBACK_SUMMARY:profile",
        );
        self.diagnostics.insert(
            summary_id.clone(),
            Diagnostic {
                id: summary_id,
                severity: DiagnosticSeverity::Info,
                code: "RUST_SYNTAX_FALLBACK_SUMMARY".into(),
                message: format!(
                    "Rust fallback classification: {} syntax-proven site(s), {} site(s) require HIR, and {} site(s) require macro or build execution",
                    summary_count("syntax_proven"),
                    summary_count("hir_required"),
                    summary_count("macro_execution_required"),
                ),
                profile_id: Some(self.profile.id.clone()),
                path: None,
                start_line: None,
                start_column: None,
                end_line: None,
                end_column: None,
                evidence: Vec::new(),
                properties: properties(fallback_summary.clone()),
            },
        );
        self.profile
            .properties
            .insert("rust_syntax_fallback_summary".into(), fallback_summary);
        validate_semantic_graph_maps_with_shared_site_evidence(
            &self.nodes,
            &self.edges,
            &self.sites,
        )
        .context("Rust worker semantic graph invariants failed")?;
        let object_count = self.nodes.len() + self.edges.len() + self.sites.len();
        let (nodes, (edges, sites)) = both(
            object_count,
            || self.nodes.into_values().collect::<Vec<_>>(),
            || {
                both(
                    object_count,
                    || self.edges.into_values().collect::<Vec<_>>(),
                    || self.sites.into_values().collect::<Vec<_>>(),
                )
            },
        );

        let files: Vec<_> = self.files.into_values().collect();
        let files_skipped = files.iter().filter(|file| file.skipped).count() as u64;
        let mut coverage = Coverage {
            profiles: 1,
            files_discovered: files.len() as u64,
            files_analyzed: files.len() as u64 - files_skipped,
            files_skipped,
            dependency_sites: sites.len() as u64,
            unsupported_syntax: self.unsupported_syntax,
            project_code_executed: false,
            completeness: Vec::new(),
            reasons: self.reasons.into_iter().collect(),
            ..Coverage::default()
        };
        for site in &sites {
            match site.resolution_status {
                ResolutionStatus::Resolved => coverage.resolved += 1,
                ResolutionStatus::Candidates => coverage.candidates += 1,
                ResolutionStatus::External => coverage.external += 1,
                ResolutionStatus::Unresolved => coverage.unresolved += 1,
            }
        }
        if coverage.files_skipped != 0 {
            coverage.reasons.push("files-skipped".into());
        }
        if coverage.unsupported_syntax != 0 {
            coverage.reasons.push("unsupported-syntax".into());
        }
        if coverage.unresolved != 0 {
            coverage.reasons.push("unresolved-sites".into());
        }
        coverage.reasons.sort();
        coverage.reasons.dedup();

        // Cargo refuses to build an unlisted package, so its files are missing
        // from no build that the graph describes.
        let syntax_complete = coverage.unsupported_syntax == 0
            && files.iter().all(|file| {
                !file.skipped || file.reason.as_deref() == Some(UNLISTED_PACKAGE_REASON)
            });
        if syntax_complete {
            coverage
                .completeness
                .push(CompletenessLevel::SyntaxComplete);
        }
        if syntax_complete
            && coverage.unresolved == 0
            && rust_semantic_complete_eligible(&self.profile, &coverage)
        {
            coverage
                .completeness
                .push(CompletenessLevel::SemanticComplete);
        }
        Ok(ScanResult {
            root: slash_path(&self.root),
            profile: self.profile,
            nodes,
            edges,
            sites,
            diagnostics: self.diagnostics.into_values().collect(),
            files,
            coverage,
            performance: Vec::new(),
            evidence_property_defaults: vec![hir_evidence_property_defaults()],
        })
    }

    fn add_workspace_node(&mut self) -> Result<String> {
        let id = self.id("workspace", None, None, None, "cargo-workspace");
        self.insert_node(GraphNode {
            id: id.clone(),
            kind: "workspace".into(),
            locator: format!("cargo-workspace:{}", self.repository_identity),
            display_name: Some("Cargo workspace".into()),
            properties: properties(json!({
                "ecosystem": "cargo",
                "root": ".",
                "safe_scan": true
            })),
        })?;
        Ok(id)
    }

    fn add_packages(&mut self, packages: &[Package], workspace_node: &str) -> Result<()> {
        for (index, package) in packages.iter().enumerate() {
            let locator = format!(
                "cargo:{}@{}#{}",
                package.name, package.version, package.rel_dir
            );
            let id = self.id(
                "package_instance",
                Some(&locator),
                Some(&package.manifest_path),
                None,
                "cargo-package",
            );
            self.insert_node(GraphNode {
                id: id.clone(),
                kind: "package_instance".into(),
                locator,
                display_name: Some(package.name.clone()),
                properties: properties(json!({
                    "ecosystem": "cargo",
                    "name": package.name,
                    "version": package.version,
                    "edition": package.edition,
                    "feature_resolver": package.feature_resolver,
                    "manifest_path": package.manifest_path,
                    "workspace_member": package.workspace_member,
                    "proc_macro": package.proc_macro,
                    "cargo_model": if package.from_metadata { "metadata" } else { "static-fallback" }
                })),
            })?;
            self.package_nodes.insert(index, id.clone());
            self.add_structural_edge(
                workspace_node,
                &id,
                "contains",
                Condition::default(),
                source_evidence(&package.manifest_path, default_span(), "workspace package"),
            )?;
        }
        Ok(())
    }

    fn discover_sources(
        &mut self,
        cargo: &CargoWorkspaces,
        walked_rust_sources: Option<Vec<PathBuf>>,
    ) -> Result<Vec<SourceUnit>> {
        let packages = &cargo.packages;
        let mut paths = Vec::new();
        let root = self.root.clone();
        let candidate_paths = if let Some(inventory) = &self.inventory {
            inventory
                .paths()
                .map(|relative| root.join(relative))
                .collect::<Vec<_>>()
        } else if let Some(walked_rust_sources) = walked_rust_sources {
            walked_rust_sources
        } else {
            WalkDir::new(&root)
                .follow_links(false)
                .into_iter()
                .filter_entry(scannable_entry)
                .map(|entry| entry.map(|entry| entry.into_path()))
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("walk Rust source tree")?
        };
        let package_uses = package_uses(cargo);
        for candidate in candidate_paths {
            if candidate.extension() != Some(OsStr::new("rs")) {
                continue;
            }
            let closest_package = candidate
                .ancestors()
                .find_map(|directory| package_uses.get(directory));
            let package_index = match closest_package {
                Some(PackageUse::Vendored) => continue,
                Some(PackageUse::Unlisted) => {
                    let ledger_path = confined_skipped_ledger_path(
                        &root,
                        &candidate,
                        &relative_path(&root, &candidate),
                    );
                    self.mark_file_skipped(&ledger_path, UNLISTED_PACKAGE_REASON);
                    continue;
                }
                Some(PackageUse::Built(index)) => Some(*index),
                Some(PackageUse::NoPackage) | None => None,
            };
            let metadata = match fs::symlink_metadata(&candidate) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspect Rust source {}", candidate.display()));
                }
            };
            if metadata.file_type().is_symlink() {
                let original = relative_path(&root, &candidate);
                let ledger_path = confined_skipped_ledger_path(&root, &candidate, &original);
                let reason =
                    format!("Rust source symlink {original} was not followed in safe mode");
                self.mark_file_skipped(&ledger_path, &reason);
                self.add_diagnostic(
                    DiagnosticSeverity::Warning,
                    "RUST_SOURCE_PATH_CONFINEMENT",
                    &reason,
                    Some(&ledger_path),
                    None,
                    &original,
                );
            } else if metadata.is_file() {
                paths.push((candidate, package_index));
            }
        }
        paths.sort();

        let analyzed = map_long(&paths, |(path, _)| {
            let source = read_text_within(&self.root, path)?;
            let syntax = SourceSyntax::of(&source);
            anyhow::Ok((source, syntax))
        });
        let mut sources = Vec::with_capacity(paths.len());
        for ((abs_path, package_index), source_result) in paths.iter().zip(analyzed) {
            let original_rel_path = relative_path(&self.root, abs_path);
            let rel_path = if source_result.is_ok() {
                original_rel_path.clone()
            } else {
                skipped_ledger_path(&original_rel_path)
            };
            self.ensure_file_coverage(&rel_path);
            let package_locator = package_index.map(|index| package_locator(&packages[index]));
            let file_id = self.id(
                "file",
                package_locator.as_deref(),
                Some(&rel_path),
                None,
                "rust-source",
            );
            let (source, syntax) = match source_result {
                Ok((source, syntax)) => (Some(source), syntax),
                Err(error) => {
                    let reason = format!(
                        "Rust source {original_rel_path} could not be safely read: {error:#}"
                    );
                    self.mark_file_skipped(&rel_path, &reason);
                    self.unsupported_syntax += 1;
                    self.add_diagnostic(
                        DiagnosticSeverity::Error,
                        "RUST_SOURCE_READ",
                        &reason,
                        Some(&rel_path),
                        None,
                        &original_rel_path,
                    );
                    (None, SourceSyntax::default())
                }
            };
            let generated = source
                .as_deref()
                .unwrap_or_default()
                .lines()
                .take(8)
                .any(|line| line.contains("@generated") || line.contains("DO NOT EDIT"));
            let content_hash = source.as_deref().map(source_content_hash);
            self.insert_node(GraphNode {
                id: file_id.clone(),
                kind: "file".into(),
                locator: format!("file:{rel_path}"),
                display_name: Some(rel_path.clone()),
                properties: properties(json!({
                    "language": "rust",
                    "path": rel_path,
                    "generated": generated,
                    "package": package_index.map(|index| packages[index].name.clone()),
                    "package_locator": package_locator,
                    "content_hash": content_hash
                })),
            })?;
            self.file_nodes.insert(rel_path.clone(), file_id);

            if let Some(error) = &syntax.parse_error {
                self.mark_file_skipped(&rel_path, "Rust syntax could not be parsed");
                self.unsupported_syntax += 1;
                self.add_diagnostic(
                    DiagnosticSeverity::Warning,
                    "RUST_PARSE_ERROR",
                    error,
                    Some(&rel_path),
                    None,
                    &rel_path,
                );
            }
            sources.push(SourceUnit {
                rel_path,
                package_index: *package_index,
                text: source,
                hir_syntax_facts: syntax.hir_facts,
                parsed: syntax.parsed,
                no_std: syntax.no_std,
                no_implicit_prelude: syntax.no_implicit_prelude,
                occurrences: syntax.occurrences,
            });
        }
        Ok(sources)
    }

    /// Records why HIR was skipped so the degradation stays machine readable
    /// in the profile, the coverage reasons, and a warning diagnostic.
    ///
    /// The syntax-only marks are recorded whenever the worker runs without
    /// HIR, even when an earlier HIR enable gate already
    /// stopped the project model. `preserve_gate_state` keeps that gate's
    /// own `rust_hir_project_model` and `rust_hir_enable_gate` values so the
    /// more specific reason is not overwritten.
    fn skip_hir(&mut self, skip: &'static HirSkipRecord, preserve_gate_state: bool) {
        self.hir_skip = Some(skip);
        self.profile
            .properties
            .insert("rust_hir_mode".into(), Value::String("syntax-only".into()));
        if !preserve_gate_state {
            self.set_hir_gate("not-invoked", skip.enable_gate);
        }
        self.reasons.insert(skip.reason.into());
        self.add_diagnostic(
            DiagnosticSeverity::Warning,
            skip.diagnostic_code,
            &format!(
                "rust-analyzer HIR semantic analysis was skipped because {}; syntax analysis continues without HIR imports, types, or calls; {}",
                skip.cause, skip.remediation
            ),
            None,
            None,
            skip.reason,
        );
    }

    fn record_toolchain_declaration(
        &mut self,
        declaration: &RustToolchainDeclaration,
        hir_toolchain_status: ToolchainProbeStatus,
    ) {
        match declaration {
            RustToolchainDeclaration::Valid { path, channel }
                if channel != RUST_TOOLCHAIN_BASELINE =>
            {
                let consequence = if hir_toolchain_status == ToolchainProbeStatus::Compatible {
                    self.reasons
                        .insert("rust-toolchain-differs-from-baseline".into());
                    "HIR, when it runs, uses the baseline, so language and standard-library differences are not reflected and the result is not semantic-complete"
                } else {
                    "static analysis continues on a best-effort basis"
                };
                self.add_diagnostic(
                DiagnosticSeverity::Info,
                "RUST_TOOLCHAIN_BEST_EFFORT",
                &format!(
                    "repository declares Rust {channel} rather than the verified {RUST_TOOLCHAIN_BASELINE} baseline; {consequence}"
                ),
                Some(path),
                None,
                &format!("toolchain:{channel}"),
            );
            }
            RustToolchainDeclaration::Invalid { path, reason } => {
                self.add_diagnostic(
                DiagnosticSeverity::Warning,
                "RUST_TOOLCHAIN_INVALID",
                &format!(
                    "repository toolchain declaration is not safely usable: {reason}; static analysis continues without HIR"
                ),
                Some(path),
                None,
                "toolchain:invalid",
            );
            }
            RustToolchainDeclaration::Absent | RustToolchainDeclaration::Valid { .. } => {}
        }
    }

    /// Returns the workspaces whose own toolchain declaration HIR cannot
    /// represent. The declaration of the scan root applies to the whole scan
    /// and is not looked at here.
    fn workspaces_with_unsupported_toolchain(
        &mut self,
        cargo: &CargoWorkspaces,
        hir_toolchain_status: ToolchainProbeStatus,
    ) -> BTreeSet<usize> {
        let mut unsupported = BTreeSet::new();
        for (index, workspace) in cargo.workspaces.iter().enumerate() {
            let declaration = nested_rust_toolchain(&self.root, &workspace.manifest_path);
            self.record_toolchain_declaration(&declaration, hir_toolchain_status);
            let Some(reason) = declaration.rejection_reason() else {
                continue;
            };
            unsupported.insert(index);
            self.reasons.insert("rust-hir-unsupported".into());
            self.add_diagnostic(
                DiagnosticSeverity::Warning,
                "RUST_HIR_TOOLCHAIN_UNSUPPORTED",
                &format!(
                    "{reason}; HIR is disabled for the Cargo workspaces below it and syntax analysis continues"
                ),
                declaration.path(),
                None,
                "rust-hir-toolchain:workspace",
            );
        }
        unsupported
    }

    /// Applies the HIR enable gates (toolchain, edition, crate graph) and
    /// returns the workspaces that pass, by index. When none does, HIR is
    /// blocked and the stopping gate's state is recorded.
    fn apply_hir_enable_gates(
        &mut self,
        cargo: &CargoWorkspaces,
        hir_toolchain_status: ToolchainProbeStatus,
    ) -> BTreeSet<usize> {
        if hir_toolchain_status != ToolchainProbeStatus::Compatible {
            self.set_hir_gate("not-invoked", "toolchain-unsupported");
            return BTreeSet::new();
        }
        let unsupported_toolchains =
            self.workspaces_with_unsupported_toolchain(cargo, hir_toolchain_status);
        let unsupported_editions: BTreeMap<_, _> = cargo
            .packages
            .iter()
            .enumerate()
            .filter_map(|(index, package)| Some((index, unsupported_edition(package)?)))
            .collect();
        let workspaces_with_unsupported_editions: BTreeSet<_> = unsupported_editions
            .keys()
            .flat_map(|index| &cargo.packages[*index].user_workspaces)
            .copied()
            .collect();
        let passing: BTreeSet<_> = cargo
            .workspaces
            .iter()
            .enumerate()
            .filter(|(index, workspace)| {
                workspace.metadata_succeeded
                    && !unsupported_toolchains.contains(index)
                    && !workspaces_with_unsupported_editions.contains(index)
            })
            .map(|(index, _)| index)
            .collect();
        if passing.is_empty() {
            if !unsupported_toolchains.is_empty() {
                self.set_hir_gate("not-invoked", "toolchain-unsupported");
            } else if unsupported_editions.is_empty() {
                self.set_hir_gate("unavailable", "crate-graph-unavailable");
            } else {
                self.set_hir_gate("unsupported", "input-unsupported");
            }
        }
        for (path, edition) in unsupported_editions.into_values() {
            self.reasons.insert("rust-hir-unsupported".into());
            self.add_diagnostic(
                DiagnosticSeverity::Warning,
                "RUST_HIR_INPUT_UNSUPPORTED",
                &format!("Rust edition {edition} is outside the verified HIR compatibility matrix; syntax analysis continues"),
                Some(path),
                None,
                &format!("unsupported-edition:{edition}"),
            );
        }
        passing
    }

    fn build_hir_project_model(
        &mut self,
        cargo: &CargoWorkspaces,
        sources: &mut [SourceUnit],
        hir_toolchain_status: ToolchainProbeStatus,
        hir_mode: HirMode,
    ) -> Option<SafeProjectModel> {
        let crate_graph_source = if cargo
            .workspaces
            .iter()
            .any(|workspace| workspace.metadata_succeeded)
        {
            "confined-cargo-metadata"
        } else if !cargo.workspaces.is_empty() {
            "static-manifest-fallback"
        } else {
            "none"
        };
        self.profile.properties.insert(
            "crate_graph_source".into(),
            Value::String(crate_graph_source.into()),
        );

        let workspaces = self.apply_hir_enable_gates(cargo, hir_toolchain_status);
        if let Some(skip) = hir_mode.skip_record() {
            self.skip_hir(skip, workspaces.is_empty());
            return None;
        }
        if workspaces.is_empty() {
            return None;
        }
        let mut sysroot = self.load_sysroot();
        let model = match self.build_model_of_workspaces(cargo, &workspaces, sources, &mut sysroot)
        {
            Err(error) if workspaces.len() > 1 => self.build_model_of_usable_workspaces(
                cargo,
                &workspaces,
                sources,
                &mut sysroot,
                error,
            ),
            result => result,
        };
        match model {
            Ok(model) => {
                for source in sources {
                    source.text = None;
                    source.hir_syntax_facts = None;
                }
                self.record_hir_project_model(&model);
                Some(model)
            }
            Err(error) => {
                self.record_hir_project_error(&error, true);
                None
            }
        }
    }

    /// Leaves out the workspaces that the model cannot represent, so that they
    /// do not take HIR away from the others. `error` is that of all together.
    fn build_model_of_usable_workspaces(
        &mut self,
        cargo: &CargoWorkspaces,
        workspaces: &BTreeSet<usize>,
        sources: &mut [SourceUnit],
        sysroot: &mut Option<AttestedSysroot>,
        mut error: ProjectModelError,
    ) -> std::result::Result<SafeProjectModel, ProjectModelError> {
        let mut usable = BTreeSet::new();
        for workspace in workspaces {
            match self.probe_workspace(cargo, *workspace, sources) {
                Ok(()) => {
                    usable.insert(*workspace);
                }
                Err(error) => self.record_hir_project_error(&error, false),
            }
        }
        let mut is_untried = usable.len() < workspaces.len();
        while usable.len() > 1 {
            if is_untried {
                match self.build_model_of_workspaces(cargo, &usable, sources, sysroot) {
                    Ok(model) => return Ok(model),
                    Err(usable_error) => error = usable_error,
                }
            }
            // They fail only in combination.
            self.record_hir_project_error(&error, false);
            for workspace in conflicting_workspaces(cargo, &usable, error.path.as_deref()) {
                usable.remove(&workspace);
                self.record_missing_crate_graph(&cargo.workspaces[workspace].manifest_path);
            }
            is_untried = true;
        }
        if usable.is_empty() {
            return Err(error);
        }
        self.build_model_of_workspaces(cargo, &usable, sources, sysroot)
    }

    /// Checks whether a workspace has a model on its own.
    fn probe_workspace(
        &self,
        cargo: &CargoWorkspaces,
        workspace: usize,
        sources: &[SourceUnit],
    ) -> std::result::Result<(), ProjectModelError> {
        let (packages, model_indices) = model_packages(cargo, &BTreeSet::from([workspace]));
        let inventory = sources
            .iter()
            .filter_map(|source| {
                Some(InventorySource {
                    rel_path: source.rel_path.clone(),
                    referenced_files: self.referenced_files(source),
                    package_index: Some(*model_indices.get(&source.package_index?)?),
                    text: source.text.clone()?,
                    syntax_facts: source.hir_syntax_facts.clone(),
                })
            })
            .collect();
        build_safe_project_model_with_sysroot_owned(
            &packages,
            inventory,
            None,
            &self.hir_project_profile(cargo, &packages),
            Path::new(""),
        )
        .map(drop)
    }

    fn build_model_of_workspaces(
        &self,
        cargo: &CargoWorkspaces,
        workspaces: &BTreeSet<usize>,
        sources: &mut [SourceUnit],
        sysroot: &mut Option<AttestedSysroot>,
    ) -> std::result::Result<SafeProjectModel, ProjectModelError> {
        let (packages, model_indices) = model_packages(cargo, workspaces);
        // A single workspace is the last attempt, so nothing needs the inputs
        // again and they are not held in memory twice.
        let is_last_attempt = workspaces.len() == 1;
        let inventory = sources
            .iter_mut()
            .filter_map(|source| {
                let package_index = *model_indices.get(&source.package_index?)?;
                let referenced_files = self.referenced_files(source);
                let (text, syntax_facts) = if is_last_attempt {
                    (source.text.take(), source.hir_syntax_facts.take())
                } else {
                    (source.text.clone(), source.hir_syntax_facts.clone())
                };
                Some(InventorySource {
                    rel_path: source.rel_path.clone(),
                    package_index: Some(package_index),
                    referenced_files,
                    text: text?,
                    syntax_facts,
                })
            })
            .collect();
        let sysroot = if is_last_attempt {
            sysroot.take()
        } else {
            sysroot.clone()
        };
        build_safe_project_model_with_sysroot_owned(
            &packages,
            inventory,
            sysroot,
            &self.hir_project_profile(cargo, &packages),
            Path::new(""),
        )
    }

    fn hir_project_profile(
        &self,
        cargo: &CargoWorkspaces,
        model_packages: &[Package],
    ) -> HirProjectProfile {
        let is_declared = |packages: &[Package], feature: &str| {
            packages
                .iter()
                .filter(|package| package.is_analysis_root)
                .any(|package| declares_requested_feature(package, feature))
        };
        // A feature of a workspace that is not in the model is no error of the
        // others.
        let requested_features = self
            .profile
            .properties
            .get("requested_features")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|feature| {
                is_declared(model_packages, feature) || !is_declared(&cargo.packages, feature)
            })
            .map(str::to_owned)
            .collect();
        let mode = match self.profile.command.as_deref() {
            Some("test") => HirProjectMode::Test,
            Some("build") => HirProjectMode::Build,
            Some("check") | None | Some(_) => HirProjectMode::Check,
        };
        HirProjectProfile {
            target_triple: self.profile.target.clone().unwrap_or_default(),
            mode,
            requested_features,
        }
    }

    fn load_sysroot(&mut self) -> Option<AttestedSysroot> {
        match load_attested_sysroot(
            self.rust_release_gate == RELEASE_GATE_VERIFIED,
            std::env::var_os(RUST_SYSROOT_ROOT_ENV).as_deref(),
        ) {
            Ok(sysroot) => {
                self.profile.properties.insert(
                    "rust_hir_sysroot_status".into(),
                    Value::String("attested".into()),
                );
                self.profile.properties.insert(
                    "rust_hir_sysroot_file_count".into(),
                    Value::from(sysroot.files.len() as u64),
                );
                Some(sysroot)
            }
            Err(reason) => {
                self.profile.properties.insert(
                    "rust_hir_sysroot_status".into(),
                    Value::String("unavailable".into()),
                );
                self.reasons.insert("rust-hir-sysroot-unavailable".into());
                self.add_diagnostic(
                    DiagnosticSeverity::Warning,
                    "RUST_HIR_SYSROOT_UNAVAILABLE",
                    &format!(
                        "the pinned bundled Rust sysroot is unavailable; syntax and local HIR analysis continue without semantic completeness: {reason}"
                    ),
                    None,
                    None,
                    "rust-hir-sysroot-unavailable",
                );
                None
            }
        }
    }

    fn record_hir_project_model(&mut self, model: &SafeProjectModel) {
        let _ = model.database();
        let snapshot = model.snapshot();
        let file_count = snapshot
            .files
            .iter()
            .filter(|file| !file.path.starts_with("rust-sysroot/"))
            .count() as u64;
        let crate_count = snapshot.crates.len() as u64;
        let sysroot_crate_count = snapshot.sysroot_crates.len() as u64;
        let external_count = snapshot.externals.len() as u64;
        self.set_hir_gate("ready", "semantic-emission-pending");
        self.profile.properties.insert(
            "rust_hir_project_file_count".into(),
            Value::from(file_count),
        );
        self.profile.properties.insert(
            "rust_hir_project_crate_count".into(),
            Value::from(crate_count),
        );
        self.profile.properties.insert(
            "rust_hir_sysroot_crate_count".into(),
            Value::from(sysroot_crate_count),
        );
        self.profile.properties.insert(
            "rust_hir_project_external_count".into(),
            Value::from(external_count),
        );
        self.add_diagnostic(
            DiagnosticSeverity::Info,
            "RUST_HIR_PROJECT_MODEL_READY",
            &format!(
                "safe Rust project model admitted {file_count} inventory files, {crate_count} local crates, and {sysroot_crate_count} attested sysroot crates"
            ),
            None,
            None,
            "rust-hir-project-model-ready",
        );
        if external_count != 0 {
            self.reasons
                .insert("rust-hir-external-definition-unavailable".into());
            let unavailable = if sysroot_crate_count == 0 {
                "external dependency and sysroot crate definitions"
            } else {
                "external dependency definitions"
            };
            self.add_diagnostic(
                DiagnosticSeverity::Warning,
                "RUST_HIR_EXTERNAL_DEFINITION_UNAVAILABLE",
                &format!(
                    "{external_count} {unavailable} were recorded as sentinels and were not loaded"
                ),
                None,
                None,
                "rust-hir-external-definition-unavailable",
            );
        }
        self.record_project_model_issues(&snapshot.issues);
    }

    /// Records why the model could not be built. `blocks_hir` tells that no
    /// workspace is left to build it from.
    fn record_hir_project_error(&mut self, error: &ProjectModelError, blocks_hir: bool) {
        let (project_model, enable_gate, reason, code, identity) = match error.kind {
            ProjectModelErrorKind::UnsupportedInput => (
                "unsupported",
                "input-unsupported",
                "rust-hir-unsupported",
                "RUST_HIR_INPUT_UNSUPPORTED",
                "rust-hir-input-unsupported",
            ),
            ProjectModelErrorKind::Incomplete => (
                "unavailable",
                "crate-graph-unavailable",
                "rust-hir-crate-graph-unavailable",
                "RUST_HIR_CRATE_GRAPH_UNAVAILABLE",
                "rust-hir-project-model-unavailable",
            ),
        };
        if blocks_hir {
            self.set_hir_gate(project_model, enable_gate);
        }
        self.reasons.insert(reason.into());
        self.add_diagnostic(
            DiagnosticSeverity::Warning,
            code,
            &error.reason,
            error.path.as_deref(),
            None,
            identity,
        );
    }

    /// Records that a workspace is not in the project model.
    fn record_missing_crate_graph(&mut self, manifest_path: &str) {
        self.reasons
            .insert("rust-hir-crate-graph-unavailable".into());
        self.add_diagnostic(
            DiagnosticSeverity::Warning,
            "RUST_HIR_CRATE_GRAPH_UNAVAILABLE",
            "a confined Cargo crate graph was unavailable; HIR remains disabled for the packages of this manifest and syntax analysis continues",
            Some(manifest_path),
            None,
            "rust-hir-crate-graph-unavailable",
        );
    }

    fn set_hir_gate(&mut self, project_model: &str, enable_gate: &str) {
        for (key, value) in [
            ("rust_hir_project_model", project_model),
            ("rust_hir_enable_gate", enable_gate),
        ] {
            self.profile
                .properties
                .insert(key.into(), Value::String(value.into()));
        }
    }

    fn extract_hir_semantics(
        &mut self,
        packages: &[Package],
        sources: &[SourceUnit],
        model: SafeProjectModel,
        semantic_extractor: SemanticExtractor,
    ) {
        let extracted = (|| -> Result<(SemanticDelta, BTreeMap<String, SemanticCrateContext>)> {
            let contexts = self.semantic_crate_contexts(packages, &model)?;
            // A file of a package that the model left out is loaded only for the
            // packages that include it. Its occurrences keep their syntax sites,
            // which also stand for the package that owns the file.
            let loaded_packages: BTreeSet<usize> = model
                .snapshot()
                .crates
                .iter()
                .filter_map(|krate| package_index_of_crate(packages, &krate.key))
                .collect();
            let occurrences_by_path = sources
                .iter()
                .filter(|source| {
                    source.parsed
                        && source
                            .package_index
                            .is_some_and(|package_index| loaded_packages.contains(&package_index))
                })
                .map(|source| (source.rel_path.as_str(), source.occurrences.as_slice()))
                .collect();
            let delta =
                semantic_extractor(&model, &contexts, &occurrences_by_path, &self.profile.id)?;
            Ok((delta, contexts))
        })();
        // The rust-analyzer database holds every query result of the
        // extraction. Release it before the delta is merged so that the
        // database and the merged graph are never resident together (#564).
        drop(model);
        let result = extracted.and_then(|(mut delta, contexts)| {
            let counts = SemanticDeltaCounts::of(&delta);
            let issues = std::mem::take(&mut delta.issues);
            self.merge_semantic_delta(delta)?;
            Ok((counts, issues, contexts))
        });

        match result {
            Ok((counts, issues, contexts)) => {
                let SemanticDeltaCounts {
                    node_count,
                    relation_count,
                    site_count,
                    call_site_count,
                } = counts;
                let issue_count = issues.len() as u64;
                self.profile.properties.insert(
                    "analysis".into(),
                    Value::String("syntax+hir-imports-types-calls".into()),
                );
                self.profile.properties.insert(
                    "analysis_backend".into(),
                    Value::String("static-syntax+rust-analyzer-hir".into()),
                );
                self.profile.properties.insert(
                    "rust_hir_backend".into(),
                    Value::String("rust-analyzer-hir".into()),
                );
                self.profile.properties.insert(
                    "rust_hir_status".into(),
                    Value::String(
                        if issue_count == 0 {
                            "import-type-call-graph-emitted"
                        } else {
                            "import-type-call-graph-partial"
                        }
                        .into(),
                    ),
                );
                self.profile.properties.insert(
                    "rust_hir_enable_gate".into(),
                    Value::String(self.rust_release_gate.into()),
                );
                self.profile.properties.insert(
                    "rust_hir_semantic_node_count".into(),
                    Value::from(node_count),
                );
                self.profile.properties.insert(
                    "rust_hir_semantic_relation_count".into(),
                    Value::from(relation_count),
                );
                self.profile.properties.insert(
                    "rust_hir_semantic_site_count".into(),
                    Value::from(site_count),
                );
                self.profile.properties.insert(
                    "rust_hir_semantic_call_site_count".into(),
                    Value::from(call_site_count),
                );
                self.profile.properties.insert(
                    "rust_hir_semantic_issue_count".into(),
                    Value::from(issue_count),
                );
                self.profile.properties.insert(
                    "rust_hir_active_cfg_by_crate".into(),
                    serde_json::to_value(
                        contexts
                            .iter()
                            .map(|(crate_identity, context)| {
                                (crate_identity.as_str(), context.cfg.as_slice())
                            })
                            .collect::<BTreeMap<_, _>>(),
                    )
                    .expect("Rust HIR active cfg profile is JSON serializable"),
                );
                self.add_diagnostic(
                    DiagnosticSeverity::Info,
                    "RUST_HIR_SEMANTIC_GRAPH_READY",
                    &format!(
                        "rust-analyzer emitted {node_count} semantic nodes, {site_count} dependency sites, and {relation_count} relations from the confined project model"
                    ),
                    None,
                    None,
                    "rust-hir-semantic-graph-ready",
                );
                for issue in issues {
                    self.reasons.insert("rust-hir-semantic-incomplete".into());
                    self.add_diagnostic(
                        DiagnosticSeverity::Warning,
                        issue.code,
                        &issue.reason,
                        issue.path.as_deref(),
                        None,
                        &format!("{}:{}", issue.code, issue.reason),
                    );
                }
            }
            Err(_error) => {
                self.reasons.insert("rust-hir-backend-failure".into());
                self.profile.properties.insert(
                    "rust_hir_backend".into(),
                    Value::String("rust-analyzer-hir".into()),
                );
                self.profile
                    .properties
                    .insert("rust_hir_status".into(), Value::String("failed".into()));
                self.profile.properties.insert(
                    "rust_hir_enable_gate".into(),
                    Value::String("semantic-backend-failure".into()),
                );
                self.profile.properties.insert(
                    "rust_hir_failure_kind".into(),
                    Value::String("typed-recoverable".into()),
                );
                self.profile.properties.insert(
                    "rust_hir_failure_stage".into(),
                    Value::String("semantic-extraction-or-validation".into()),
                );
                self.add_diagnostic(
                    DiagnosticSeverity::Warning,
                    "RUST_HIR_BACKEND_FAILURE",
                    "Rust HIR semantic graph was discarded atomically after a typed backend failure; syntax graph output was preserved",
                    None,
                    None,
                    "rust-hir-backend-failure",
                );
            }
        }
    }

    fn semantic_crate_contexts(
        &self,
        packages: &[Package],
        model: &SafeProjectModel,
    ) -> Result<BTreeMap<String, SemanticCrateContext>> {
        let mut contexts = BTreeMap::new();
        for krate in &model.snapshot().crates {
            let package_index = package_index_of_crate(packages, &krate.key)
                .with_context(|| format!("map semantic crate {} to Cargo package", krate.key))?;
            let package = &packages[package_index];
            let scope = format!("{}:{}", krate.target_kind, krate.target_name);
            let mut module_nodes = BTreeMap::new();
            let mut ambiguous_module_paths = BTreeSet::new();
            for (key, node_ids) in &self.module_nodes {
                if key.package_index != package_index || key.scope != scope {
                    continue;
                }
                if node_ids.len() == 1 {
                    module_nodes.insert(
                        key.path.clone(),
                        node_ids.iter().next().expect("one module node").clone(),
                    );
                } else if !node_ids.is_empty() {
                    ambiguous_module_paths.insert(key.path.clone());
                }
            }
            if !module_nodes.contains_key(&Vec::new())
                && !ambiguous_module_paths.contains(&Vec::new())
            {
                bail!("semantic crate {} has no syntax root module", krate.key);
            }
            contexts.insert(
                krate.key.clone(),
                SemanticCrateContext {
                    package_locator: package_locator(package),
                    is_in_primary_workspace: package.is_in_primary_workspace,
                    module_nodes,
                    ambiguous_module_paths,
                    cfg: krate.cfg.clone(),
                },
            );
        }
        Ok(contexts)
    }

    /// Unions a validated HIR semantic delta into the syntax graph.
    ///
    /// The merge is atomic: on any conflict or validation failure every node,
    /// edge, site, and file counter it added is removed again, so the syntax
    /// graph is left exactly as it was. It moves the delta in and records only
    /// the keys it inserted instead of cloning the whole graph, because on a
    /// large workspace a second copy of the graph alone takes gigabytes (#564).
    fn merge_semantic_delta(&mut self, delta: SemanticDelta) -> Result<()> {
        let SemanticDelta {
            nodes,
            edges,
            sites,
            refined_use_keys,
            refined_type_use_keys,
            refined_call_keys,
            issues: _,
        } = delta;
        let mut semantic_import_sites = 0_usize;
        let mut semantic_type_use_sites = 0_usize;
        let mut semantic_call_sites = 0_usize;
        for site in &sites {
            match site.kind.as_str() {
                "rust_use" | "rust_reexport" | "extern_crate" => semantic_import_sites += 1,
                "type_use" => semantic_type_use_sites += 1,
                "call" => semantic_call_sites += 1,
                _ => {}
            }
        }
        if semantic_import_sites != refined_use_keys.len() {
            bail!(
                "semantic import refinement ledger has {semantic_import_sites} sites but {} occurrence keys",
                refined_use_keys.len()
            );
        }
        if semantic_type_use_sites != refined_type_use_keys.len() {
            bail!(
                "semantic type-use refinement ledger has {semantic_type_use_sites} sites but {} occurrence keys",
                refined_type_use_keys.len()
            );
        }
        if semantic_call_sites != refined_call_keys.len() {
            bail!(
                "semantic call refinement ledger has {semantic_call_sites} sites but {} occurrence keys",
                refined_call_keys.len()
            );
        }

        let mut inserted = SemanticMergeUndo::default();
        let merged = self
            .insert_semantic_delta(nodes, edges, sites, &mut inserted)
            .and_then(|()| {
                validate_semantic_graph_maps_with_shared_site_evidence(
                    &self.nodes,
                    &self.edges,
                    &self.sites,
                )
                .context("validate Rust HIR semantic delta")
            });
        if let Err(error) = merged {
            self.undo_semantic_merge(inserted);
            return Err(error);
        }
        self.semantic_type_use_occurrences
            .extend(refined_type_use_keys);
        self.semantic_call_occurrences.extend(refined_call_keys);
        Ok(())
    }

    fn insert_semantic_delta(
        &mut self,
        nodes: Vec<GraphNode>,
        edges: Vec<GraphEdge>,
        sites: Vec<DependencySite>,
        inserted: &mut SemanticMergeUndo,
    ) -> Result<()> {
        for node in nodes {
            match self.nodes.entry(node.id.clone()) {
                Entry::Occupied(existing) if existing.get() == &node => {}
                Entry::Occupied(_) => bail!("semantic delta conflicts with node {}", node.id),
                Entry::Vacant(vacant) => {
                    inserted.nodes.push(node.id.clone());
                    vacant.insert(node);
                }
            }
        }
        for site in sites {
            let vacant = match self.sites.entry(site.id.clone()) {
                Entry::Occupied(existing) if existing.get() == &site => continue,
                Entry::Occupied(_) => bail!("semantic delta conflicts with site {}", site.id),
                Entry::Vacant(vacant) => vacant,
            };
            let primary = site
                .evidence
                .first()
                .with_context(|| format!("semantic site {} has no evidence", site.id))?;
            let path = primary
                .path
                .as_deref()
                .with_context(|| format!("semantic site {} has no evidence path", site.id))?;
            let file = self.files.get_mut(path).with_context(|| {
                format!("semantic site {} references unknown file {path}", site.id)
            })?;
            file.discovered_sites += 1;
            file.emitted_sites += 1;
            inserted.site_files.push(path.to_owned());
            inserted.sites.push(site.id.clone());
            vacant.insert(site);
        }
        for edge in edges {
            match self.edges.entry(edge.id.clone()) {
                Entry::Occupied(existing) if existing.get() == &edge => {}
                Entry::Occupied(_) => bail!("semantic delta conflicts with edge {}", edge.id),
                Entry::Vacant(vacant) => {
                    inserted.edges.push(edge.id.clone());
                    vacant.insert(edge);
                }
            }
        }
        Ok(())
    }

    fn undo_semantic_merge(&mut self, inserted: SemanticMergeUndo) {
        for id in inserted.nodes {
            self.nodes.remove(&id);
        }
        for id in inserted.edges {
            self.edges.remove(&id);
        }
        for id in inserted.sites {
            self.sites.remove(&id);
        }
        for path in inserted.site_files {
            if let Some(file) = self.files.get_mut(&path) {
                file.discovered_sites -= 1;
                file.emitted_sites -= 1;
            }
        }
    }

    /// Reports what the ready project model left out or assumed. The other
    /// issues of the model already have a diagnostic of their own.
    fn record_project_model_issues(&mut self, issues: &[ProjectModelIssue]) {
        for issue in issues {
            let severity = match issue.code.as_str() {
                PACKAGE_CFG_UNDETERMINED | TARGET_KIND_UNSUPPORTED => {
                    self.reasons
                        .insert("rust-hir-project-model-incomplete".into());
                    DiagnosticSeverity::Warning
                }
                CUSTOM_CFG_UNSET => {
                    self.reasons.insert("rust-hir-cfg-assumed".into());
                    DiagnosticSeverity::Info
                }
                _ => continue,
            };
            self.add_diagnostic(
                severity,
                &issue.code,
                &issue.reason,
                issue.path.as_deref(),
                None,
                &format!("{}:{}", issue.code, issue.reason),
            );
        }
    }

    fn add_targets(&mut self, packages: &[Package]) -> Result<()> {
        for (package_index, package) in packages.iter().enumerate() {
            let Some(package_node) = self.package_nodes.get(&package_index).cloned() else {
                continue;
            };
            for target in &package.targets {
                let locator = format!(
                    "cargo-target:{}@{}#{}:{}:{}",
                    package.name, package.version, package.rel_dir, target.kind, target.name
                );
                let target_id = self.id(
                    "build_unit",
                    Some(&package_locator(package)),
                    Some(&target.src_path),
                    Some(&self.profile.id),
                    &target_scope(target),
                );
                self.insert_node(GraphNode {
                    id: target_id.clone(),
                    kind: "build_unit".into(),
                    locator,
                    display_name: Some(format!("{} ({})", target.name, target.kind)),
                    properties: properties(json!({
                        "language": "rust",
                        "package": package.name,
                        "target_name": target.name,
                        "target_kind": target.kind,
                        "src_path": target.src_path,
                        "edition": target.edition,
                        "required_features": target.required_features,
                        "test": target.test,
                        "proc_macro": target.proc_macro,
                        "profile_id": self.profile.id,
                        "cargo_model": if package.from_metadata { "metadata" } else { "static-fallback" }
                    })),
                })?;
                let evidence = source_evidence(
                    &package.manifest_path,
                    default_span(),
                    "Cargo target declaration",
                );
                self.add_structural_edge(
                    &package_node,
                    &target_id,
                    "contains",
                    Condition::default(),
                    evidence.clone(),
                )?;
                if let Some(file_id) = self.file_nodes.get(&target.src_path).cloned() {
                    self.add_structural_edge(
                        &target_id,
                        &file_id,
                        "contains",
                        Condition::default(),
                        evidence.clone(),
                    )?;
                    let module_id = self.id(
                        "module",
                        Some(&package_locator(package)),
                        Some(&target.src_path),
                        Some(&self.profile.id),
                        &format!("crate-root:{}:{}", target.kind, target.name),
                    );
                    let scope = target_scope(target);
                    self.insert_node(GraphNode {
                        id: module_id.clone(),
                        kind: "module".into(),
                        locator: format!("rust-module:{}:{scope}::", package.module_package_name()),
                        display_name: Some(target.name.clone()),
                        properties: properties(json!({
                            "language": "rust",
                            "crate_root": true,
                            "source_path": target.src_path,
                            "target_kind": target.kind,
                            "crate_scope": scope,
                            "canonical_module_path": "",
                            "profile_id": self.profile.id
                        })),
                    })?;
                    let root_context = ModuleContext {
                        scope: scope.clone(),
                        path: Vec::new(),
                    };
                    self.record_module_context(
                        (package_index, target.src_path.clone()),
                        root_context,
                        ChildModuleDirectory::Beside,
                    );
                    self.module_nodes
                        .entry(ModuleKey {
                            package_index,
                            scope,
                            path: Vec::new(),
                        })
                        .or_default()
                        .insert(module_id.clone());
                    self.add_structural_edge(
                        &target_id,
                        &module_id,
                        "contains",
                        Condition::default(),
                        evidence.clone(),
                    )?;
                    self.add_structural_edge(
                        &module_id,
                        &file_id,
                        "declares",
                        Condition::default(),
                        evidence,
                    )?;
                } else {
                    self.add_diagnostic(
                        DiagnosticSeverity::Warning,
                        "CARGO_TARGET_SOURCE_MISSING",
                        &format!("Cargo target source {} was not found", target.src_path),
                        Some(&package.manifest_path),
                        None,
                        &target_scope(target),
                    );
                }
            }
        }
        Ok(())
    }

    fn add_manifest_dependencies(&mut self, cargo: &CargoWorkspaces) -> Result<()> {
        let packages = &cargo.packages;
        let package_by_dir: BTreeMap<_, _> = packages
            .iter()
            .enumerate()
            .map(|(index, package)| (normalize_path(&package.dir), index))
            .collect();
        for (package_index, package) in packages.iter().enumerate() {
            let Some(source) = self.package_nodes.get(&package_index).cloned() else {
                continue;
            };
            let lock_path = cargo.package_lock_paths[package_index].as_ref();
            for dependency in &package.dependencies {
                let resolution =
                    self.resolve_manifest_dependency(package, &package_by_dir, dependency)?;
                self.dependency_resolutions
                    .entry((package_index, dependency.alias.replace('-', "_")))
                    .or_insert_with(|| resolution.clone());
                let mut evidence = source_evidence(
                    &package.manifest_path,
                    default_span(),
                    &format!("Cargo {} dependency", dependency.kind.as_str()),
                );
                if dependency.locked {
                    evidence
                        .properties
                        .insert("lock_resolved".into(), Value::Bool(true));
                    if let Some(lock_path) = lock_path {
                        evidence
                            .properties
                            .insert("lock_path".into(), Value::String(lock_path.clone()));
                    }
                }
                self.add_site(
                    &source,
                    "cargo_dependency",
                    &dependency.alias,
                    dependency.kind.edge_kind(),
                    dependency.condition.clone(),
                    resolution,
                    evidence,
                )?;
                self.increment_file_site(&package.manifest_path);
            }
        }
        Ok(())
    }

    fn resolve_manifest_dependency(
        &mut self,
        source_package: &Package,
        package_by_dir: &BTreeMap<PathBuf, usize>,
        dependency: &Dependency,
    ) -> Result<TargetResolution> {
        // Two packages can leave the version out in different ways, and both
        // get the same external node.
        let version = dependency.version.as_deref().unwrap_or("*");
        if let Some(path) = &dependency.path
            && let Some(index) = package_by_dir.get(&normalize_path(path))
            && let Some(target) = self.package_nodes.get(index)
        {
            return Ok(resolved(target.clone()));
        }
        if let Some(path) = &dependency.path
            && !path.starts_with(&self.root)
        {
            let identity = stable_id_from_value(
                "outside_path",
                &json!({
                    "source_package": package_locator(source_package),
                    "dependency_alias": dependency.alias,
                    "dependency_package": dependency.package,
                    "version": dependency.version,
                }),
            );
            let digest = identity.rsplit(':').next().expect("stable ID has a digest");
            let locator = format!(
                "cargo-path:{}@{}#outside-{}",
                dependency.package,
                version,
                &digest[..16]
            );
            let target = self.external_node(&locator, &dependency.package, Some(version))?;
            self.add_diagnostic(
                DiagnosticSeverity::Info,
                "EXTERNAL_PATH_DEPENDENCY",
                &format!(
                    "Path dependency {} is outside the scan root and was not traversed",
                    dependency.alias
                ),
                Some(&source_package.manifest_path),
                None,
                &format!("{}:{}", source_package.name, dependency.alias),
            );
            return Ok(external(target));
        }
        // Name-only dependencies are registry/external dependencies. A local
        // workspace package is only selected when Cargo's path form identified it.
        let mut locator = format!("cargo:{}@{}", dependency.package, version);
        if let Some(source) = &dependency.source
            && !source.starts_with("registry+")
        {
            let identity = stable_id_from_value("cargo_source", &json!({"source": source}));
            let digest = identity.rsplit(':').next().expect("stable ID has a digest");
            locator.push_str(&format!("#source-{}", &digest[..16]));
        }
        let target = self.external_node(&locator, &dependency.package, Some(version))?;
        if dependency.locked {
            Ok(external(target))
        } else {
            Ok(TargetResolution {
                target_ids: vec![target],
                status: ResolutionStatus::External,
                precision: Precision::Heuristic,
                reason: Some(
                    "dependency version is a manifest requirement and was not lock-resolved".into(),
                ),
            })
        }
    }

    fn add_unexecuted_build_capabilities(&mut self, packages: &[Package]) -> Result<()> {
        for (index, package) in packages.iter().enumerate() {
            if let Some(build_script) = &package.build_script {
                let source = self
                    .file_nodes
                    .get(build_script)
                    .cloned()
                    .or_else(|| self.package_nodes.get(&index).cloned())
                    .expect("package node exists");
                let span = default_span();
                let evidence = source_evidence(build_script, span, "build script not executed");
                let known_sites = self.sites.len();
                let unknown = self.unknown_node(
                    "build_script_output",
                    build_script,
                    build_script,
                    span,
                    "safe scan does not execute build scripts",
                )?;
                self.add_site(
                    &source,
                    "build_script_execution",
                    build_script,
                    "generates",
                    Condition::default(),
                    unresolved(unknown, "safe scan does not execute build scripts"),
                    evidence.clone(),
                )?;
                // Packages can share one build script, which is then one site.
                if self.sites.len() > known_sites {
                    self.increment_file_site(build_script);
                }
                self.reasons.insert("build-script-not-executed".into());
                self.add_diagnostic(
                    DiagnosticSeverity::Warning,
                    "BUILD_SCRIPT_NOT_EXECUTED",
                    "Build script was discovered but not executed in safe scan mode",
                    Some(build_script),
                    Some(evidence),
                    &package.name,
                );
            }
            if package.proc_macro {
                let source = self.package_nodes[&index].clone();
                let evidence = source_evidence(
                    &package.manifest_path,
                    default_span(),
                    "procedural macro crate not executed",
                );
                let unknown = self.unknown_node(
                    "proc_macro_expansion",
                    &package.name,
                    &package.manifest_path,
                    default_span(),
                    "safe scan does not execute procedural macros",
                )?;
                self.add_site(
                    &source,
                    "proc_macro_execution",
                    &package.name,
                    "expands",
                    Condition::default(),
                    unresolved(unknown, "safe scan does not execute procedural macros"),
                    evidence.clone(),
                )?;
                self.increment_file_site(&package.manifest_path);
                self.reasons.insert("proc-macro-not-executed".into());
                self.add_diagnostic(
                    DiagnosticSeverity::Warning,
                    "PROC_MACRO_NOT_EXECUTED",
                    "Procedural macro crate was discovered but not executed in safe scan mode",
                    Some(&package.manifest_path),
                    Some(evidence),
                    &package.name,
                );
            }
        }
        Ok(())
    }

    fn prepare_module_contexts(&mut self, packages: &[Package], sources: &[SourceUnit]) {
        self.propagate_module_contexts(sources);

        // Files that are not reachable from a statically visible `mod`
        // declaration are still inventoried. Give them a deterministic
        // filesystem-derived context, but prefer declaration-derived contexts
        // (including `#[path]`) whenever one is available.
        for source in sources {
            let Some(package_index) = source.package_index else {
                continue;
            };
            let key = (package_index, source.rel_path.clone());
            if self
                .source_module_contexts
                .get(&key)
                .is_some_and(|contexts| !contexts.is_empty())
            {
                continue;
            }
            let child_directory = child_directory_from_file_name(&source.rel_path);
            for context in inferred_module_contexts(&packages[package_index], &source.rel_path) {
                self.record_module_context(key.clone(), context, child_directory);
            }
        }
        self.propagate_module_contexts(sources);
    }

    /// The inventory files that the literal `include!` calls and `#[path]`
    /// attributes of a source file name. rust-analyzer lists the files of all
    /// other modules, but those of function bodies only on demand. There a
    /// module needs a `#[path]`, which is relative to the directory of the file
    /// unless an inline module surrounds it. That case, and modules that such a
    /// file declares in turn, are not listed.
    fn referenced_files(&self, source: &SourceUnit) -> Vec<ReferencedFile> {
        let directory = Path::new(&source.rel_path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        source
            .occurrences
            .iter()
            .filter_map(|occurrence| {
                let (path, condition) = match occurrence {
                    Occurrence::Module {
                        inline: false,
                        inline_ancestors,
                        path_override: Some(path),
                        condition,
                        ..
                    } if inline_ancestors.is_empty() => (path, condition),
                    Occurrence::Include {
                        macro_name,
                        argument: Some(path),
                        condition,
                        ..
                    } if macro_name == "include" => (path, condition),
                    _ => return None,
                };
                let path = slash_path(&normalize_path(&directory.join(path)));
                self.file_nodes.contains_key(&path).then(|| ReferencedFile {
                    path,
                    condition: CfgPredicate::from_condition(condition),
                })
            })
            .collect()
    }

    /// Returns whether this way of loading the file was not known yet.
    fn record_module_context(
        &mut self,
        file: (usize, String),
        context: ModuleContext,
        child_directory: ChildModuleDirectory,
    ) -> bool {
        self.source_module_contexts
            .entry(file)
            .or_default()
            .entry(context)
            .or_default()
            .insert(child_directory)
    }

    fn propagate_module_contexts(&mut self, sources: &[SourceUnit]) {
        let mut sources_by_key: HashMap<(usize, &str), usize> = HashMap::new();
        for (index, source) in sources.iter().enumerate() {
            if let (Some(package_index), true) = (source.package_index, source.parsed) {
                sources_by_key.insert((package_index, source.rel_path.as_str()), index);
            }
        }
        let mut outgoing_cache: HashMap<(usize, ChildModuleDirectory), Vec<ModuleFileEdge>> =
            HashMap::new();
        let mut worklist = VecDeque::new();
        for ((package_index, rel_path), contexts) in &self.source_module_contexts {
            for (context, child_directories) in contexts {
                for child_directory in child_directories {
                    worklist.push_back((
                        (*package_index, rel_path.clone()),
                        context.clone(),
                        *child_directory,
                        vec![rel_path.clone()],
                    ));
                }
            }
        }
        while let Some(((package_index, rel_path), context, child_directory, ancestry)) =
            worklist.pop_front()
        {
            let Some(&source_index) = sources_by_key.get(&(package_index, rel_path.as_str()))
            else {
                continue;
            };
            let edges = outgoing_cache
                .entry((source_index, child_directory))
                .or_insert_with(|| {
                    let source = &sources[source_index];
                    let mut edges = Vec::new();
                    for occurrence in &source.occurrences {
                        let Occurrence::Module {
                            name,
                            inline: false,
                            inline_ancestors,
                            inline_ancestor_paths,
                            path_override,
                            ..
                        } = occurrence
                        else {
                            continue;
                        };
                        for file in module_file_candidates(
                            &source.rel_path,
                            child_directory,
                            name,
                            inline_ancestors,
                            inline_ancestor_paths,
                            path_override.as_deref(),
                        ) {
                            if self.file_nodes.contains_key(&file.rel_path) {
                                let mut module_path = inline_ancestors.clone();
                                module_path.push(name.clone());
                                edges.push(ModuleFileEdge { file, module_path });
                            }
                        }
                    }
                    edges
                });
            for edge in edges.iter() {
                let candidate = &edge.file.rel_path;
                if *candidate == rel_path || ancestry.iter().any(|visited| visited == candidate) {
                    continue;
                }
                let mut path = context.path.clone();
                path.extend(edge.module_path.iter().cloned());
                let child = ModuleContext {
                    scope: context.scope.clone(),
                    path,
                };
                let child_file = (package_index, candidate.clone());
                if self.record_module_context(
                    child_file.clone(),
                    child.clone(),
                    edge.file.child_directory,
                ) {
                    let mut child_ancestry = Vec::with_capacity(ancestry.len() + 1);
                    child_ancestry.extend(ancestry.iter().cloned());
                    child_ancestry.push(candidate.clone());
                    worklist.push_back((
                        child_file,
                        child,
                        edge.file.child_directory,
                        child_ancestry,
                    ));
                }
            }
        }
    }

    fn index_modules(&mut self, packages: &[Package], sources: &[SourceUnit]) -> Result<()> {
        self.prepare_module_contexts(packages, sources);
        for ((package_index, rel_path), contexts) in &self.source_module_contexts {
            let Some(file_node) = self.file_nodes.get(rel_path) else {
                continue;
            };
            for context in contexts.keys() {
                self.module_body_files
                    .entry(ModuleKey {
                        package_index: *package_index,
                        scope: context.scope.clone(),
                        path: context.path.clone(),
                    })
                    .or_default()
                    .insert(file_node.clone());
            }
        }
        for source in sources {
            let (Some(package_index), true) = (source.package_index, source.parsed) else {
                continue;
            };
            let package = &packages[package_index];
            let source_node = self.file_nodes[&source.rel_path].clone();
            for occurrence in source
                .occurrences
                .iter()
                .filter_map(|occurrence| match occurrence {
                    Occurrence::Module { .. } => Some(occurrence.clone()),
                    _ => None,
                })
            {
                let Occurrence::Module {
                    name,
                    inline,
                    inline_ancestors,
                    condition,
                    span,
                    ..
                } = occurrence
                else {
                    continue;
                };
                let contexts = self
                    .source_module_contexts
                    .get(&(package_index, source.rel_path.clone()))
                    .cloned()
                    .unwrap_or_default();
                for context in contexts.into_keys() {
                    let mut module_path = context.path.clone();
                    module_path.extend(inline_ancestors.iter().cloned());
                    module_path.push(name.clone());
                    let canonical_name = module_path.join("::");
                    let module_id = self.id(
                        "module",
                        Some(&package_locator(package)),
                        Some(&source.rel_path),
                        Some(&self.profile.id),
                        &format!("module:{}:{canonical_name}", context.scope),
                    );
                    self.insert_node(GraphNode {
                        id: module_id.clone(),
                        kind: "module".into(),
                        locator: format!(
                            "rust-module:{}:{}::{canonical_name}",
                            package.module_package_name(),
                            context.scope
                        ),
                        display_name: Some(canonical_name.clone()),
                        properties: properties(json!({
                            "language": "rust",
                            "inline": inline,
                            "source_path": source.rel_path,
                            "profile_id": self.profile.id,
                            "crate_scope": context.scope,
                            "canonical_module_path": canonical_name
                        })),
                    })?;
                    let module_key = ModuleKey {
                        package_index,
                        scope: context.scope,
                        path: module_path,
                    };
                    if inline {
                        self.module_body_files
                            .entry(module_key.clone())
                            .or_default()
                            .insert(source_node.clone());
                    }
                    self.module_nodes
                        .entry(module_key)
                        .or_default()
                        .insert(module_id.clone());
                    self.add_structural_edge(
                        &source_node,
                        &module_id,
                        "declares",
                        condition.clone(),
                        source_evidence(&source.rel_path, span, "module declaration"),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn index_module_bindings(&mut self, sources: &[SourceUnit]) {
        enum Binding {
            Local { name: String, visible: bool },
            Named(ModuleReexport),
            Glob(ModuleGlob),
            OpaqueItems,
        }
        for source in sources {
            let (Some(package_index), true) = (source.package_index, source.parsed) else {
                continue;
            };
            let Some(contexts) = self
                .source_module_contexts
                .get(&(package_index, source.rel_path.clone()))
            else {
                continue;
            };
            for occurrence in &source.occurrences {
                let (inline_ancestors, binding) = match occurrence {
                    Occurrence::ItemDefinition {
                        name,
                        visible,
                        inline_ancestors,
                    } => (
                        inline_ancestors,
                        Binding::Local {
                            name: name.clone(),
                            visible: *visible,
                        },
                    ),
                    Occurrence::ItemMacroInvocation { inline_ancestors } => {
                        (inline_ancestors, Binding::OpaqueItems)
                    }
                    Occurrence::Use {
                        target_specifier,
                        alias,
                        glob,
                        reexport,
                        module_scope: true,
                        inline_ancestors,
                        span,
                        ..
                    } => {
                        let binding = if *glob {
                            Binding::Glob(ModuleGlob {
                                public: *reexport,
                                target_specifier: target_specifier.clone(),
                                path: source.rel_path.clone(),
                                span: *span,
                            })
                        } else {
                            // `use path as _` binds no name.
                            let Some(name) = use_binding_name(target_specifier, alias.as_deref())
                            else {
                                continue;
                            };
                            if *reexport {
                                Binding::Named(ModuleReexport {
                                    name,
                                    target_specifier: target_specifier.clone(),
                                    path: source.rel_path.clone(),
                                    span: *span,
                                })
                            } else {
                                Binding::Local {
                                    name,
                                    visible: false,
                                }
                            }
                        };
                        (inline_ancestors, binding)
                    }
                    Occurrence::ExternCrate {
                        specifier,
                        alias,
                        inline_ancestors,
                        ..
                    } => {
                        let Some(name) = use_binding_name(specifier, alias.as_deref()) else {
                            continue;
                        };
                        (
                            inline_ancestors,
                            Binding::Local {
                                name,
                                visible: false,
                            },
                        )
                    }
                    _ => continue,
                };
                for context in contexts.keys() {
                    let mut path = context.path.clone();
                    path.extend(inline_ancestors.iter().cloned());
                    let bindings = self
                        .module_bindings
                        .entry(ModuleKey {
                            package_index,
                            scope: context.scope.clone(),
                            path,
                        })
                        .or_default();
                    match &binding {
                        Binding::Local { name, visible } => {
                            if *visible {
                                bindings.visible.insert(name.clone());
                            }
                            bindings.local.insert(name.clone());
                        }
                        Binding::Named(reexport) => bindings.named_reexports.push(reexport.clone()),
                        Binding::Glob(glob) => bindings.globs.push(glob.clone()),
                        Binding::OpaqueItems => bindings.opaque_items = true,
                    }
                }
            }
        }
    }

    /// Resolves the target of a `pub use` leaf of module `from` to a module
    /// with a known body file and the path segments below it. Paths that
    /// leave the crate, or whose module the syntax index does not know, give
    /// `None`.
    fn reexport_target(
        &self,
        from: &ModuleKey,
        specifier: &str,
    ) -> Option<(ModuleKey, Vec<String>)> {
        if specifier.starts_with("::") {
            return None;
        }
        let parts: Vec<String> = specifier
            .split("::")
            .filter(|part| !part.is_empty() && *part != "*")
            .map(|part| part.trim_start_matches("r#").to_owned())
            .collect();
        let first = parts.first()?;
        let module_key = |path: Vec<String>| ModuleKey {
            package_index: from.package_index,
            scope: from.scope.clone(),
            path,
        };
        let (mut path, cursor) = match first.as_str() {
            "crate" => (Vec::new(), 1),
            "self" => (from.path.clone(), 1),
            "super" => {
                let mut path = from.path.clone();
                let mut cursor = 0;
                while parts.get(cursor).is_some_and(|part| part == "super") {
                    path.pop()?;
                    cursor += 1;
                }
                (path, cursor)
            }
            _ => {
                // Rust 2018 uniform paths: a bare path that names a child
                // module of the re-exporting module is relative to it. Any
                // other bare path names an external crate or a local item
                // such as an enum, which the chain does not follow.
                let mut child = from.path.clone();
                child.push(first.clone());
                let child = module_key(child);
                if !self.module_body_files.contains_key(&child)
                    && !self.module_nodes.contains_key(&child)
                {
                    return None;
                }
                (from.path.clone(), 0)
            }
        };
        let base_len = path.len();
        path.extend(parts[cursor..].iter().cloned());
        for prefix_len in (base_len..=path.len()).rev() {
            let key = module_key(path[..prefix_len].to_vec());
            if self.module_body_files.contains_key(&key) {
                let rest = path[prefix_len..].to_vec();
                return Some((key, rest));
            }
            if self.module_nodes.contains_key(&key) {
                return None;
            }
        }
        None
    }

    /// Finds the module that holds `name` as seen from `module`, following
    /// `pub use` re-exports (#622). `named` says that the caller knows the
    /// module binds the name (a `use` path or a named re-export points at
    /// it); a glob probe passes `false`, and then only a binding the glob can
    /// see counts. `steps` is the lookup budget left for the whole `use` path.
    fn lookup_reexported_name(
        &self,
        module: &ModuleKey,
        name: &str,
        named: bool,
        visiting: &mut Vec<(ModuleKey, String)>,
        steps: &mut usize,
    ) -> ReexportLookup {
        if *steps == 0
            || visiting.len() > MAX_REEXPORT_CHAIN_DEPTH
            || visiting
                .iter()
                .any(|(key, visited)| key == module && visited == name)
        {
            return ReexportLookup::Abort;
        }
        *steps -= 1;
        let empty = ModuleBindings::default();
        let bindings = self.module_bindings.get(module).unwrap_or(&empty);
        let mut named_reexports: Vec<&ModuleReexport> = Vec::new();
        for reexport in &bindings.named_reexports {
            if reexport.name == name
                && !named_reexports
                    .iter()
                    .any(|seen| seen.target_specifier == reexport.target_specifier)
            {
                named_reexports.push(reexport);
            }
        }
        if bindings.local.contains(name) {
            return if !named_reexports.is_empty() {
                // An item and a re-export of the same name can coexist only
                // in different namespaces; either may be the one imported.
                ReexportLookup::Undecided
            } else if named || bindings.visible.contains(name) {
                ReexportLookup::Found(module.clone(), Vec::new())
            } else {
                ReexportLookup::NotFound
            };
        }
        match named_reexports.as_slice() {
            [] => {}
            [reexport] => {
                let hop =
                    ReexportHop::new(&reexport.path, reexport.span, &reexport.target_specifier);
                let Some((target, rest)) = self.reexport_target(module, &reexport.target_specifier)
                else {
                    return ReexportLookup::Undecided;
                };
                return match rest.as_slice() {
                    // `pub use self::child as name;` re-exports a module.
                    [] => ReexportLookup::Found(target, vec![hop]),
                    [item] => {
                        visiting.push((module.clone(), name.to_owned()));
                        let found =
                            self.lookup_reexported_name(&target, item, true, visiting, steps);
                        visiting.pop();
                        match found {
                            ReexportLookup::Found(holder, hops) => {
                                let mut chain = vec![hop];
                                chain.extend(hops);
                                ReexportLookup::Found(holder, chain)
                            }
                            // The named re-export proves that the target
                            // binds the item; stop there.
                            ReexportLookup::NotFound | ReexportLookup::Undecided => {
                                ReexportLookup::Found(target, vec![hop])
                            }
                            ReexportLookup::Abort => ReexportLookup::Abort,
                        }
                    }
                    // An item below a non-module segment (an enum variant, an
                    // associated item) or a module the index does not know.
                    _ => ReexportLookup::Undecided,
                };
            }
            _ => return ReexportLookup::Undecided,
        }
        // A private glob is visible to the module itself and its
        // descendants, which a direct `use` path may be, but a glob of the
        // module never re-exports it.
        let mut globs: Vec<&ModuleGlob> = Vec::new();
        for glob in bindings.globs.iter().filter(|glob| glob.public || named) {
            if !globs
                .iter()
                .any(|seen| seen.target_specifier == glob.target_specifier)
            {
                globs.push(glob);
            }
        }
        if bindings.opaque_items {
            // A macro may define the name here: as a glob probe it may provide
            // it, and as a direct path it would shadow every glob.
            return if named && globs.is_empty() {
                ReexportLookup::Found(module.clone(), Vec::new())
            } else {
                ReexportLookup::Undecided
            };
        }
        let mut providers = Vec::new();
        for glob in globs {
            // A glob of something other than a known module (an enum, an
            // external crate) may provide the name in another namespace, so
            // the name is not decided.
            let Some((target, rest)) = self.reexport_target(module, &glob.target_specifier) else {
                return ReexportLookup::Undecided;
            };
            if !rest.is_empty() {
                return ReexportLookup::Undecided;
            }
            visiting.push((module.clone(), name.to_owned()));
            let found = self.lookup_reexported_name(&target, name, false, visiting, steps);
            visiting.pop();
            match found {
                ReexportLookup::Found(holder, hops) => {
                    let mut chain = vec![ReexportHop::new(
                        &glob.path,
                        glob.span,
                        &glob.target_specifier,
                    )];
                    chain.extend(hops);
                    providers.push((holder, chain));
                }
                ReexportLookup::NotFound => {}
                ReexportLookup::Undecided => return ReexportLookup::Undecided,
                ReexportLookup::Abort => return ReexportLookup::Abort,
            }
        }
        if providers.len() > 1 {
            // Two globs may provide the name in different namespaces.
            return ReexportLookup::Undecided;
        }
        match providers.pop() {
            Some((holder, chain)) => ReexportLookup::Found(holder, chain),
            // The name comes from an item the index does not record.
            None if named => ReexportLookup::Found(module.clone(), Vec::new()),
            None => ReexportLookup::NotFound,
        }
    }

    fn index_syntax_types(&mut self, packages: &[Package], sources: &[SourceUnit]) -> Result<()> {
        for source in sources {
            let (Some(package_index), true) = (source.package_index, source.parsed) else {
                continue;
            };
            let package = &packages[package_index];
            let prelude_policy = self.rust_prelude_policies.entry(package_index).or_default();
            if source.no_implicit_prelude {
                prelude_policy.implicit = false;
            }
            if source.no_std {
                prelude_policy.std = false;
            }
            let package_locator = package_locator(package);
            let contexts = self
                .source_module_contexts
                .get(&(package_index, source.rel_path.clone()))
                .cloned()
                .unwrap_or_default();
            for occurrence in source
                .occurrences
                .iter()
                .filter_map(|occurrence| match occurrence {
                    Occurrence::TypeDefinition { .. } => Some(occurrence.clone()),
                    _ => None,
                })
            {
                let Occurrence::TypeDefinition {
                    name,
                    type_kind,
                    inline_ancestors,
                    condition,
                    span,
                } = occurrence
                else {
                    continue;
                };
                for context in contexts.keys() {
                    let mut type_path = context.path.clone();
                    type_path.extend(inline_ancestors.iter().cloned());
                    type_path.push(name.clone());
                    let canonical_name = type_path.join("::");
                    let resolver_identity = format!(
                        "syntax:{}:{canonical_name}:{}:{}:{}:{}:{}",
                        context.scope,
                        source.rel_path,
                        span.start_line,
                        span.start_column,
                        span.end_line,
                        span.end_column,
                    );
                    let identity = json!({
                        "language": "rust",
                        "package_locator": package_locator,
                        "crate_identity": context.scope,
                        "type_kind": type_kind,
                        "resolver_identity": resolver_identity,
                    });
                    let node_id = stable_id_from_value("type", &identity);
                    let node = GraphNode {
                        id: node_id.clone(),
                        kind: "type".into(),
                        locator: format!("rust-syntax-type:{package_locator}:{canonical_name}"),
                        display_name: Some(name.clone()),
                        properties: properties(json!({
                            "language": "rust",
                            "package_locator": package_locator,
                            "crate_identity": context.scope,
                            "type_kind": type_kind,
                            "canonical_identity": identity,
                            "resolver_identity": resolver_identity,
                            "profile_id": self.profile.id,
                            "source_path": source.rel_path,
                            "source_span": {
                                "start_line": span.start_line,
                                "start_column": span.start_column,
                                "end_line": span.end_line,
                                "end_column": span.end_column,
                            },
                            "resolution_provenance": "static-syntax",
                            "syntax_proven": true,
                        })),
                    };
                    self.syntax_type_nodes
                        .entry(SyntaxTypeKey {
                            package_index,
                            scope: context.scope.clone(),
                            path: type_path.clone(),
                        })
                        .or_default()
                        .push(SyntaxTypeCandidate {
                            node,
                            condition: condition.clone(),
                        });
                }
            }
        }
        for candidates in self.syntax_type_nodes.values_mut() {
            candidates.sort_by(|left, right| {
                (&left.node.id, left.condition.render())
                    .cmp(&(&right.node.id, right.condition.render()))
            });
            candidates.dedup();
        }
        Ok(())
    }

    fn extract_source_dependencies(
        &mut self,
        packages: &[Package],
        sources: &[SourceUnit],
    ) -> Result<()> {
        for source in sources {
            if !source.parsed {
                continue;
            }
            let source_node = self.file_nodes[&source.rel_path].clone();
            let import_bindings = syntax_import_bindings(&source.occurrences);
            for occurrence in &source.occurrences {
                match occurrence {
                    Occurrence::Use {
                        target_specifier,
                        site_specifier,
                        alias,
                        glob,
                        reexport,
                        module_scope: _,
                        inline_ancestors,
                        condition,
                        span,
                    } => {
                        let mut reexport_chain = Vec::new();
                        let resolution = self.resolve_rust_path_through_reexports(
                            packages,
                            source.package_index,
                            target_specifier,
                            &source.rel_path,
                            inline_ancestors,
                            *span,
                            Some(&mut reexport_chain),
                        )?;
                        let (site_kind, edge_kind) = if *reexport {
                            ("rust_reexport", "reexports")
                        } else {
                            ("rust_use", "imports")
                        };
                        // The same import facts the HIR adapter records, so the
                        // agent tools can name the imported binding (Issue #566).
                        let mut evidence = source_evidence(&source.rel_path, *span, site_kind);
                        evidence
                            .properties
                            .insert("target_specifier".into(), json!(target_specifier));
                        evidence.properties.insert("glob".into(), json!(*glob));
                        evidence
                            .properties
                            .insert("reexport".into(), json!(*reexport));
                        if let Some(alias) = alias {
                            evidence.properties.insert("alias".into(), json!(alias));
                        }
                        if !reexport_chain.is_empty() {
                            evidence.properties.insert(
                                "reexport_chain".into(),
                                Value::Array(
                                    reexport_chain
                                        .iter()
                                        .map(|hop| {
                                            json!({
                                                "path": hop.path,
                                                "line": hop.line,
                                                "target_specifier": hop.target_specifier,
                                            })
                                        })
                                        .collect(),
                                ),
                            );
                        }
                        self.add_site(
                            &source_node,
                            site_kind,
                            site_specifier,
                            edge_kind,
                            condition.clone(),
                            resolution,
                            evidence,
                        )?;
                        self.increment_file_site(&source.rel_path);
                    }
                    Occurrence::TypeUse {
                        specifier,
                        context,
                        inline_ancestors,
                        condition,
                        span,
                    } => {
                        let occurrence_key = TypeUseOccurrenceKey::from_occurrence(
                            &source.rel_path,
                            specifier,
                            *context,
                            inline_ancestors,
                            condition,
                            *span,
                        );
                        if self.semantic_type_use_occurrences.contains(&occurrence_key) {
                            continue;
                        }
                        let resolution = self.resolve_rust_type_fallback(
                            packages,
                            source.package_index,
                            specifier,
                            &source.rel_path,
                            inline_ancestors,
                            condition,
                            &import_bindings,
                            *span,
                        )?;
                        let mut evidence =
                            source_evidence(&source.rel_path, *span, "Rust type-use fallback");
                        evidence.properties.insert(
                            "type_use_context".into(),
                            Value::String(context.as_str().into()),
                        );
                        evidence.properties.insert(
                            "semantic_refinement".into(),
                            Value::String("unavailable".into()),
                        );
                        evidence.properties.insert(
                            "fallback_resolution_class".into(),
                            Value::String(
                                if resolution.status == ResolutionStatus::Unresolved {
                                    "hir_required"
                                } else {
                                    "syntax_proven"
                                }
                                .into(),
                            ),
                        );
                        self.add_site(
                            &source_node,
                            "type_use",
                            specifier,
                            "type_uses",
                            condition.clone(),
                            resolution,
                            evidence,
                        )?;
                        self.increment_file_site(&source.rel_path);
                    }
                    Occurrence::ExternCrate {
                        specifier,
                        alias,
                        inline_ancestors,
                        condition,
                        span,
                        ..
                    } => {
                        let resolution = self.resolve_rust_path(
                            packages,
                            source.package_index,
                            specifier,
                            &source.rel_path,
                            inline_ancestors,
                            *span,
                        )?;
                        let site_specifier = alias
                            .as_deref()
                            .map(|alias| format!("{specifier} as {alias}"))
                            .unwrap_or_else(|| specifier.clone());
                        let mut evidence = source_evidence(&source.rel_path, *span, "extern crate");
                        evidence
                            .properties
                            .insert("target_specifier".into(), json!(specifier));
                        if let Some(alias) = alias {
                            evidence.properties.insert("alias".into(), json!(alias));
                        }
                        self.add_site(
                            &source_node,
                            "extern_crate",
                            &site_specifier,
                            "imports",
                            condition.clone(),
                            resolution,
                            evidence,
                        )?;
                        self.increment_file_site(&source.rel_path);
                    }
                    Occurrence::Module {
                        name,
                        inline: false,
                        inline_ancestors,
                        inline_ancestor_paths,
                        path_override,
                        condition,
                        span,
                    } => {
                        let (specifier, resolution) = self.resolve_module_file(
                            source,
                            name,
                            inline_ancestors,
                            inline_ancestor_paths,
                            path_override.as_deref(),
                            *span,
                        )?;
                        self.add_site(
                            &source_node,
                            "module_declaration",
                            &specifier,
                            "imports",
                            condition.clone(),
                            resolution,
                            source_evidence(&source.rel_path, *span, "external module declaration"),
                        )?;
                        self.increment_file_site(&source.rel_path);
                    }
                    Occurrence::Include {
                        macro_name,
                        argument,
                        raw_argument,
                        condition,
                        span,
                    } => {
                        let (specifier, resolution) = self.resolve_include(
                            &source.rel_path,
                            macro_name,
                            argument.clone(),
                            raw_argument,
                            *span,
                        )?;
                        let edge_kind = if macro_name == "include" {
                            "imports"
                        } else {
                            "consumes_asset"
                        };
                        self.add_site(
                            &source_node,
                            macro_name,
                            &specifier,
                            edge_kind,
                            condition.clone(),
                            resolution,
                            source_evidence(&source.rel_path, *span, &format!("{macro_name}!")),
                        )?;
                        self.increment_file_site(&source.rel_path);
                    }
                    Occurrence::MacroExpansionBoundary {
                        specifier,
                        boundary_kind,
                        condition,
                        span,
                    } => {
                        let (
                            node_kind,
                            site_kind,
                            diagnostic_code,
                            coverage_reason,
                            reason,
                            message,
                        ) = if *boundary_kind == crate::source::MacroExpansionBoundaryKind::Bang {
                            (
                                "macro_expansion",
                                "macro_expansion",
                                "MACRO_EXPANSION_NOT_EVALUATED",
                                "macro-expansion-not-evaluated",
                                "macro expansion identity could not be proven safe in static scan",
                                "A bang macro boundary was preserved without assuming that its unqualified name denotes a built-in macro",
                            )
                        } else {
                            (
                                "proc_macro_expansion",
                                "proc_macro_expansion",
                                "PROC_MACRO_EXPANSION_NOT_EXECUTED",
                                "proc-macro-expansion-not-executed",
                                "macro expansion was not executed or loaded in safe scan",
                                "A derive or attribute macro boundary was preserved without executing project or external macro code",
                            )
                        };
                        let unknown = self.unknown_node(
                            node_kind,
                            specifier,
                            &source.rel_path,
                            *span,
                            reason,
                        )?;
                        let mut evidence = source_evidence(
                            &source.rel_path,
                            *span,
                            "safe macro expansion boundary",
                        );
                        evidence.properties.insert(
                            "macro_boundary_kind".into(),
                            Value::String(boundary_kind.as_str().into()),
                        );
                        evidence.properties.insert(
                            "fallback_resolution_class".into(),
                            Value::String("macro_execution_required".into()),
                        );
                        let site_id = self.add_site(
                            &source_node,
                            site_kind,
                            specifier,
                            "expands",
                            condition.clone(),
                            unresolved(unknown, reason),
                            evidence.clone(),
                        )?;
                        self.increment_file_site(&source.rel_path);
                        self.reasons.insert(coverage_reason.into());
                        self.add_aggregated_diagnostic(
                            DiagnosticSeverity::Warning,
                            diagnostic_code,
                            message,
                            site_kind,
                            "macro_execution_required",
                            "safe scan intentionally does not execute macro code; inspect the preserved dependency sites or use an explicitly authorized build observation",
                            &source.rel_path,
                            &site_id,
                            evidence,
                        );
                    }
                    Occurrence::BuildEnvironmentMacro {
                        macro_name,
                        variable,
                        raw_argument,
                        condition,
                        span,
                    } => {
                        let out_dir = variable.as_deref() == Some("OUT_DIR");
                        let specifier = variable.as_deref().unwrap_or(raw_argument.as_str());
                        let (node_kind, diagnostic_code, coverage_reason, reason, message) =
                            if out_dir {
                                (
                                    "build_script_output",
                                    "RUST_HIR_OUT_DIR_UNAVAILABLE",
                                    "rust-hir-out-dir-unavailable",
                                    "build-script OUT_DIR output is unavailable in safe scan",
                                    "env! depends on build-script OUT_DIR output, which safe scan does not execute or read",
                                )
                            } else {
                                (
                                    "build_environment",
                                    "BUILD_ENVIRONMENT_NOT_EVALUATED",
                                    "build-environment-not-evaluated",
                                    "compile-time build environment was not evaluated in safe scan",
                                    "A compile-time env!/option_env! boundary was preserved without evaluating project build environment",
                                )
                            };
                        let unknown = self.unknown_node(
                            node_kind,
                            specifier,
                            &source.rel_path,
                            *span,
                            reason,
                        )?;
                        let mut evidence = source_evidence(
                            &source.rel_path,
                            *span,
                            "safe build environment boundary",
                        );
                        evidence
                            .properties
                            .insert("macro_name".into(), Value::String(macro_name.clone()));
                        if let Some(variable) = variable {
                            evidence.properties.insert(
                                "environment_variable".into(),
                                Value::String(variable.clone()),
                            );
                        }
                        evidence.properties.insert(
                            "fallback_resolution_class".into(),
                            Value::String("macro_execution_required".into()),
                        );
                        let site_id = self.add_site(
                            &source_node,
                            "build_environment",
                            specifier,
                            "reads_build_environment",
                            condition.clone(),
                            unresolved(unknown, reason),
                            evidence.clone(),
                        )?;
                        self.increment_file_site(&source.rel_path);
                        self.reasons.insert(coverage_reason.into());
                        self.add_aggregated_diagnostic(
                            DiagnosticSeverity::Warning,
                            diagnostic_code,
                            message,
                            "build_environment",
                            "macro_execution_required",
                            "safe scan intentionally does not evaluate the project build environment; inspect the preserved dependency sites or use an explicitly authorized build observation",
                            &source.rel_path,
                            &site_id,
                            evidence,
                        );
                    }
                    Occurrence::UnsupportedAttribute {
                        specifier,
                        reason,
                        condition,
                        span,
                    } => {
                        self.unsupported_syntax += 1;
                        self.reasons.insert("unsupported-attribute".into());
                        let unknown = self.unknown_node(
                            "rust_attribute",
                            specifier,
                            &source.rel_path,
                            *span,
                            reason,
                        )?;
                        let mut evidence = source_evidence(
                            &source.rel_path,
                            *span,
                            "unsupported Rust attribute payload",
                        );
                        evidence.properties.insert(
                            "fallback_resolution_class".into(),
                            Value::String("macro_execution_required".into()),
                        );
                        let site_id = self.add_site(
                            &source_node,
                            "unsupported_attribute",
                            specifier,
                            "requires",
                            condition.clone(),
                            unresolved(unknown, reason),
                            evidence.clone(),
                        )?;
                        self.increment_file_site(&source.rel_path);
                        self.add_aggregated_diagnostic(
                            DiagnosticSeverity::Warning,
                            "RUST_ATTRIBUTE_UNSUPPORTED",
                            "A Rust attribute payload could not be parsed and was preserved as an unresolved boundary",
                            "unsupported_attribute",
                            "macro_execution_required",
                            "safe scan does not interpret unsupported attribute or proc-macro payloads; inspect the preserved dependency sites",
                            &source.rel_path,
                            &site_id,
                            evidence,
                        );
                    }
                    Occurrence::UnsupportedMacroArguments {
                        specifier,
                        condition,
                        span,
                    } => {
                        self.unsupported_syntax += 1;
                        self.reasons.insert("unsupported-macro-arguments".into());
                        let reason = "built-in macro arguments could not be inspected in safe scan";
                        let unknown = self.unknown_node(
                            "rust_macro_arguments",
                            specifier,
                            &source.rel_path,
                            *span,
                            reason,
                        )?;
                        let mut evidence = source_evidence(
                            &source.rel_path,
                            *span,
                            "unsupported built-in macro arguments",
                        );
                        evidence.properties.insert(
                            "fallback_resolution_class".into(),
                            Value::String("macro_execution_required".into()),
                        );
                        let site_id = self.add_site(
                            &source_node,
                            "unsupported_macro_arguments",
                            specifier,
                            "requires",
                            condition.clone(),
                            unresolved(unknown, reason),
                            evidence.clone(),
                        )?;
                        self.increment_file_site(&source.rel_path);
                        self.add_aggregated_diagnostic(
                            DiagnosticSeverity::Warning,
                            "RUST_MACRO_ARGUMENTS_UNSUPPORTED",
                            "Built-in macro arguments could not be parsed recursively; completeness was withheld",
                            "unsupported_macro_arguments",
                            "macro_execution_required",
                            "safe scan does not evaluate unsupported macro arguments; inspect the preserved dependency sites",
                            &source.rel_path,
                            &site_id,
                            evidence,
                        );
                    }
                    Occurrence::Call { .. }
                    | Occurrence::Module { inline: true, .. }
                    | Occurrence::TypeDefinition { .. }
                    | Occurrence::ItemDefinition { .. }
                    | Occurrence::ItemMacroInvocation { .. } => {}
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_rust_type_fallback(
        &mut self,
        packages: &[Package],
        package_index: Option<usize>,
        specifier: &str,
        path: &str,
        inline_ancestors: &[String],
        condition: &Condition,
        import_bindings: &HashMap<String, Vec<SyntaxImportBinding>>,
        span: SourceSpan,
    ) -> Result<TargetResolution> {
        let first = specifier
            .split("::")
            .find(|part| !part.is_empty())
            .unwrap_or(specifier)
            .trim_start_matches("r#");
        if let Some(resolution) = self.resolve_syntax_type_path(
            packages,
            package_index,
            specifier,
            path,
            inline_ancestors,
            condition,
        )? {
            return Ok(resolution);
        }
        let suffix = specifier
            .split("::")
            .filter(|part| !part.is_empty())
            .skip(1)
            .collect::<Vec<_>>()
            .join("::");
        let matching_imports: Vec<_> = import_bindings
            .get(first)
            .into_iter()
            .flatten()
            .filter(|binding| {
                binding.inline_ancestors == inline_ancestors
                    && condition_implies(condition, &binding.condition)
            })
            .cloned()
            .collect();
        if !matching_imports.is_empty() {
            let mut targets = BTreeSet::new();
            let mut external_only = true;
            for binding in matching_imports {
                let imported_specifier = if suffix.is_empty() {
                    binding.target_specifier.clone()
                } else {
                    format!(
                        "{}::{suffix}",
                        binding.target_specifier.trim_end_matches("::")
                    )
                };
                if let Some(resolution) = self.resolve_syntax_type_path(
                    packages,
                    package_index,
                    &imported_specifier,
                    path,
                    &binding.inline_ancestors,
                    condition,
                )? {
                    external_only = false;
                    targets.extend(resolution.target_ids);
                } else {
                    let resolution = self.resolve_rust_path(
                        packages,
                        package_index,
                        &imported_specifier,
                        path,
                        &binding.inline_ancestors,
                        binding.span,
                    )?;
                    if resolution.status == ResolutionStatus::External {
                        targets.extend(resolution.target_ids);
                    }
                }
            }
            if !targets.is_empty() {
                let target_ids: Vec<_> = targets.into_iter().collect();
                return Ok(if target_ids.len() == 1 {
                    TargetResolution {
                        target_ids,
                        status: if external_only {
                            ResolutionStatus::External
                        } else {
                            ResolutionStatus::Resolved
                        },
                        precision: Precision::Heuristic,
                        reason: Some(format!(
                            "type use is syntax-resolved through the module-scope import for {first}"
                        )),
                    }
                } else {
                    TargetResolution {
                        target_ids,
                        status: ResolutionStatus::Candidates,
                        precision: Precision::Heuristic,
                        reason: Some(format!(
                            "module-scope imports for {first} have multiple syntax-proven targets"
                        )),
                    }
                });
            }
        }
        if !specifier.contains("::") {
            let prelude = package_index
                .and_then(|index| {
                    packages.get(index).map(|package| {
                        (
                            package.edition.as_str(),
                            self.rust_prelude_policies
                                .get(&index)
                                .copied()
                                .unwrap_or_default(),
                        )
                    })
                })
                .filter(|(edition, policy)| rust_prelude_type(first, edition, *policy));
            if let Some((_, policy)) = prelude {
                let prelude_crate = if policy.std { "std" } else { "core" };
                let target = self.external_node(
                    &format!("rust-sysroot:{prelude_crate}-prelude:{first}"),
                    first,
                    Some(RUST_TOOLCHAIN_BASELINE),
                )?;
                return Ok(TargetResolution {
                    target_ids: vec![target],
                    status: ResolutionStatus::External,
                    precision: Precision::Heuristic,
                    reason: Some(format!(
                        "{first} is provided by the Rust {prelude_crate} prelude; a macro or glob shadow can only be excluded by HIR"
                    )),
                });
            }
        } else {
            let mut resolution = self.resolve_rust_path(
                packages,
                package_index,
                specifier,
                path,
                inline_ancestors,
                span,
            )?;
            if resolution.status == ResolutionStatus::External {
                resolution.precision = Precision::Heuristic;
                resolution.reason = Some(
                    "qualified type path has a syntax-proven external crate root; exact item resolution requires HIR"
                        .into(),
                );
                return Ok(resolution);
            }
        }
        if matches!(first, "std" | "core" | "alloc" | "proc_macro") {
            let target = self.external_node(&format!("rust-sysroot:{first}"), first, None)?;
            return Ok(TargetResolution {
                target_ids: vec![target],
                status: ResolutionStatus::External,
                precision: Precision::Heuristic,
                reason: Some(format!(
                    "type use is rooted in external sysroot crate {first}, but exact HIR resolution was unavailable"
                )),
            });
        }
        if let Some(package_index) = package_index
            && let Some(resolution) = self
                .dependency_resolutions
                .get(&(package_index, first.to_owned()))
            && resolution.status == ResolutionStatus::External
        {
            let mut resolution = resolution.clone();
            resolution.precision = Precision::Heuristic;
            resolution.reason = Some(format!(
                "type use is rooted in external dependency {first}, but exact HIR resolution was unavailable"
            ));
            return Ok(resolution);
        }

        let package_name = package_index
            .and_then(|index| packages.get(index))
            .map(|package| package.name.as_str())
            .unwrap_or("unknown");
        let reason = format!(
            "type use was recognized in package {package_name}, but exact HIR resolution was unavailable"
        );
        let unknown = self.unknown_node("rust_type", specifier, path, span, &reason)?;
        Ok(unresolved(unknown, &reason))
    }

    fn resolve_syntax_type_path(
        &mut self,
        packages: &[Package],
        package_index: Option<usize>,
        specifier: &str,
        path: &str,
        inline_ancestors: &[String],
        condition: &Condition,
    ) -> Result<Option<TargetResolution>> {
        let Some(package_index) = package_index else {
            return Ok(None);
        };
        let Some(package) = packages.get(package_index) else {
            return Ok(None);
        };
        let parts = specifier
            .split("::")
            .filter(|part| !part.is_empty())
            .map(|part| part.trim_start_matches("r#").to_owned())
            .collect::<Vec<_>>();
        let Some(first) = parts.first().map(String::as_str) else {
            return Ok(None);
        };

        let Some(contexts) = self
            .source_module_contexts
            .get(&(package_index, path.to_owned()))
            .cloned()
        else {
            return Ok(None);
        };
        let mut targets = BTreeMap::<String, GraphNode>::new();
        for context in contexts.keys() {
            let mut type_path;
            let mut cursor;
            match first {
                "crate" => {
                    type_path = Vec::new();
                    cursor = 1;
                }
                "self" => {
                    type_path = context.path.clone();
                    type_path.extend(inline_ancestors.iter().cloned());
                    cursor = 1;
                }
                "super" => {
                    type_path = context.path.clone();
                    type_path.extend(inline_ancestors.iter().cloned());
                    cursor = 0;
                    while parts.get(cursor).is_some_and(|part| part == "super") {
                        type_path.pop();
                        cursor += 1;
                    }
                }
                package_name if package_name == package.name.replace('-', "_") => {
                    type_path = Vec::new();
                    cursor = 1;
                }
                _ => {
                    type_path = context.path.clone();
                    type_path.extend(inline_ancestors.iter().cloned());
                    cursor = 0;
                }
            }
            type_path.extend(parts[cursor..].iter().cloned());
            let key = SyntaxTypeKey {
                package_index,
                scope: context.scope.clone(),
                path: type_path,
            };
            if let Some(candidates) = self.syntax_type_nodes.get(&key) {
                targets.extend(
                    candidates
                        .iter()
                        .filter(|candidate| condition_implies(condition, &candidate.condition))
                        .map(|candidate| (candidate.node.id.clone(), candidate.node.clone())),
                );
            }
        }
        for node in targets.values().cloned() {
            self.insert_node(node)?;
        }
        let target_ids = targets.into_keys().collect::<Vec<_>>();
        Ok(match target_ids.len() {
            0 => None,
            1 => Some(TargetResolution {
                target_ids,
                status: ResolutionStatus::Resolved,
                precision: Precision::Heuristic,
                reason: Some(
                    "type path matches an explicit source declaration in the same static crate graph"
                        .into(),
                ),
            }),
            _ => Some(TargetResolution {
                target_ids,
                status: ResolutionStatus::Candidates,
                precision: Precision::Heuristic,
                reason: Some(
                    "type path matches multiple condition-compatible source declarations".into(),
                ),
            }),
        })
    }

    fn resolve_rust_path(
        &mut self,
        packages: &[Package],
        package_index: Option<usize>,
        specifier: &str,
        path: &str,
        inline_ancestors: &[String],
        span: SourceSpan,
    ) -> Result<TargetResolution> {
        self.resolve_rust_path_through_reexports(
            packages,
            package_index,
            specifier,
            path,
            inline_ancestors,
            span,
            None,
        )
    }

    /// Resolves a Rust path like `resolve_rust_path`. With `reexport_chain`,
    /// a path that names an item of a module is also followed through the
    /// module's `pub use` re-exports to the file of the module that holds
    /// the item (#622), and the re-exports followed are appended to it.
    #[allow(clippy::too_many_arguments)]
    fn resolve_rust_path_through_reexports(
        &mut self,
        packages: &[Package],
        package_index: Option<usize>,
        specifier: &str,
        path: &str,
        inline_ancestors: &[String],
        span: SourceSpan,
        mut reexport_chain: Option<&mut Vec<ReexportHop>>,
    ) -> Result<TargetResolution> {
        let parts: Vec<String> = specifier
            .split("::")
            .filter(|part| !part.is_empty() && *part != "*")
            .map(|part| part.trim_start_matches("r#").to_owned())
            .collect();
        let first = parts
            .first()
            .map(String::as_str)
            .unwrap_or(specifier.trim_start_matches("r#"));
        if matches!(first, "std" | "core" | "alloc" | "proc_macro") {
            let target = self.external_node(&format!("rust-sysroot:{first}"), first, None)?;
            return Ok(external(target));
        }
        if let Some(package_index) = package_index {
            let package = &packages[package_index];
            if first == package.name.replace('-', "_") {
                return Ok(resolved(self.package_nodes[&package_index].clone()));
            }
            if !matches!(first, "crate" | "self" | "super")
                && let Some(resolution) = self
                    .dependency_resolutions
                    .get(&(package_index, first.to_owned()))
            {
                return Ok(resolution.clone());
            }

            let contexts = self
                .source_module_contexts
                .get(&(package_index, path.to_owned()))
                .cloned()
                .unwrap_or_default();
            let mut targets = BTreeSet::new();
            // A path that names the crate root explicitly (`crate::Item`,
            // `super::Item` from a top-level module) resolves to the root
            // file. Paths rooted in the extern prelude never fall back to the
            // crate root, because their first segment may name an item that
            // is not a module at all.
            let explicit_root = matches!(first, "crate" | "self" | "super");
            let own_file = self.file_nodes.get(path).cloned();
            for context in contexts.into_keys() {
                let mut module_path;
                let mut cursor;
                match first {
                    "crate" => {
                        module_path = Vec::new();
                        cursor = 1;
                    }
                    "self" => {
                        module_path = context.path.clone();
                        module_path.extend(inline_ancestors.iter().cloned());
                        cursor = 1;
                    }
                    "super" => {
                        module_path = context.path.clone();
                        module_path.extend(inline_ancestors.iter().cloned());
                        cursor = 0;
                        while parts.get(cursor).is_some_and(|part| part == "super") {
                            module_path.pop();
                            cursor += 1;
                        }
                    }
                    _ => {
                        // Rust 2018+ `use foo::bar` paths are rooted in the
                        // crate/external prelude. Dependency aliases were
                        // checked above, so the remaining path starts at this
                        // crate root.
                        module_path = Vec::new();
                        cursor = 0;
                    }
                }
                module_path.extend(parts[cursor..].iter().cloned());
                let shortest_prefix = usize::from(!explicit_root);
                for prefix_len in (shortest_prefix..=module_path.len()).rev() {
                    let key = ModuleKey {
                        package_index,
                        scope: context.scope.clone(),
                        path: module_path[..prefix_len].to_vec(),
                    };
                    // Prefer the file that holds the module's items, so that
                    // `use crate::a::Item` is a file-level dependency on the
                    // file of module `a` rather than on the file that merely
                    // declares `mod a;`. A path into the importing file itself
                    // keeps the module-level target instead of a file
                    // self-loop.
                    let body_files = self.module_body_files.get(&key);
                    let other_files: Vec<_> = body_files
                        .into_iter()
                        .flatten()
                        .filter(|file| Some(*file) != own_file.as_ref())
                        .cloned()
                        .collect();
                    // The module's re-exports may lead out of the importing
                    // file even when the module body is that file.
                    if body_files.is_some()
                        && let (Some(chain), [item]) =
                            (reexport_chain.as_deref_mut(), &module_path[prefix_len..])
                        && let Some((files, hops)) =
                            self.reexported_item_files(&key, item, own_file.as_ref())
                    {
                        targets.extend(files);
                        for hop in hops {
                            if !chain.contains(&hop) {
                                chain.push(hop);
                            }
                        }
                        break;
                    }
                    if !other_files.is_empty() {
                        targets.extend(other_files);
                        break;
                    }
                    if let Some(nodes) = self.module_nodes.get(&key) {
                        targets.extend(nodes.iter().cloned());
                        break;
                    }
                    if body_files.is_some() {
                        break;
                    }
                }
            }
            if !targets.is_empty() {
                let target_ids: Vec<_> = targets.into_iter().collect();
                return Ok(if target_ids.len() == 1 {
                    resolved(target_ids[0].clone())
                } else {
                    TargetResolution {
                        target_ids,
                        status: ResolutionStatus::Candidates,
                        precision: Precision::Overapprox,
                        reason: Some(
                            "path is present in multiple Rust crate/module contexts".into(),
                        ),
                    }
                });
            }
        }
        let unknown = self.unknown_node(
            "rust_path",
            specifier,
            path,
            span,
            "path could not be resolved by static syntax analysis",
        )?;
        Ok(unresolved(
            unknown,
            "path could not be resolved by static syntax analysis",
        ))
    }

    /// The body files of the module that holds `item` of `module` when the
    /// item is reached through `pub use` re-exports, with the re-exports
    /// followed. `None` keeps the module itself as the target: the item is
    /// defined there, or where it lives cannot be decided.
    fn reexported_item_files(
        &self,
        module: &ModuleKey,
        item: &str,
        own_file: Option<&String>,
    ) -> Option<(Vec<String>, Vec<ReexportHop>)> {
        let mut steps = MAX_REEXPORT_LOOKUP_STEPS;
        let ReexportLookup::Found(holder, hops) =
            self.lookup_reexported_name(module, item, true, &mut Vec::new(), &mut steps)
        else {
            return None;
        };
        if hops.is_empty() || &holder == module {
            return None;
        }
        let files: Vec<_> = self
            .module_body_files
            .get(&holder)?
            .iter()
            .filter(|file| Some(*file) != own_file)
            .cloned()
            .collect();
        (!files.is_empty()).then_some((files, hops))
    }

    /// Every way the file is loaded, or its file name when it is not known to be
    /// part of a module tree.
    fn child_directories_of(&self, source: &SourceUnit) -> BTreeSet<ChildModuleDirectory> {
        let directories: BTreeSet<_> = source
            .package_index
            .and_then(|package_index| {
                self.source_module_contexts
                    .get(&(package_index, source.rel_path.clone()))
            })
            .into_iter()
            .flat_map(BTreeMap::values)
            .flatten()
            .copied()
            .collect();
        if directories.is_empty() {
            BTreeSet::from([child_directory_from_file_name(&source.rel_path)])
        } else {
            directories
        }
    }

    fn resolve_module_file(
        &mut self,
        source: &SourceUnit,
        name: &str,
        inline_ancestors: &[String],
        inline_ancestor_paths: &[Option<String>],
        path_override: Option<&str>,
        span: SourceSpan,
    ) -> Result<(String, TargetResolution)> {
        let specifier = path_override.unwrap_or(name).to_owned();
        let target_ids: Vec<_> = self
            .child_directories_of(source)
            .into_iter()
            .flat_map(|child_directory| {
                module_file_candidates(
                    &source.rel_path,
                    child_directory,
                    name,
                    inline_ancestors,
                    inline_ancestor_paths,
                    path_override,
                )
            })
            .filter_map(|candidate| self.file_nodes.get(&candidate.rel_path).cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let resolution = match target_ids.len() {
            0 => {
                let unknown = self.unknown_node(
                    "module_file",
                    &specifier,
                    &source.rel_path,
                    span,
                    "declared module file was not found",
                )?;
                unresolved(unknown, "declared module file was not found")
            }
            1 => resolved(target_ids[0].clone()),
            _ => TargetResolution {
                target_ids,
                status: ResolutionStatus::Candidates,
                precision: Precision::Overapprox,
                reason: Some("multiple module file candidates exist".into()),
            },
        };
        Ok((specifier, resolution))
    }

    fn resolve_include(
        &mut self,
        source_path: &str,
        macro_name: &str,
        argument: Option<String>,
        raw_argument: &str,
        span: SourceSpan,
    ) -> Result<(String, TargetResolution)> {
        let Some(argument) = argument else {
            self.unsupported_syntax += 1;
            let out_dir_boundary = raw_argument.contains("OUT_DIR");
            let (diagnostic_code, coverage_reason, message, unresolved_reason) = if out_dir_boundary
            {
                (
                    "RUST_HIR_OUT_DIR_UNAVAILABLE",
                    "rust-hir-out-dir-unavailable",
                    "include! depends on build-script OUT_DIR output, which safe scan does not execute or read",
                    "build-script OUT_DIR output is unavailable in safe scan",
                )
            } else {
                (
                    "DYNAMIC_INCLUDE_UNRESOLVED",
                    "dynamic-include",
                    "include macro argument is not a string literal",
                    "include argument is not a string literal",
                )
            };
            self.reasons.insert(coverage_reason.into());
            let evidence = source_evidence(source_path, span, "dynamic include boundary");
            self.add_diagnostic(
                DiagnosticSeverity::Warning,
                diagnostic_code,
                message,
                Some(source_path),
                Some(evidence),
                &format!(
                    "{source_path}:{}:{}:{}:{}:{macro_name}",
                    span.start_line, span.start_column, span.end_line, span.end_column
                ),
            );
            let unknown = self.unknown_node(
                "include",
                raw_argument,
                source_path,
                span,
                unresolved_reason,
            )?;
            return Ok((raw_argument.into(), unresolved(unknown, unresolved_reason)));
        };
        let argument_path = Path::new(&argument);
        let relative = if argument_path.is_absolute() {
            None
        } else {
            Some(normalize_path(
                &Path::new(source_path)
                    .parent()
                    .unwrap_or(Path::new(""))
                    .join(argument_path),
            ))
        };
        let safe_relative = relative.filter(|path| {
            !path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::RootDir))
        });
        if let Some(relative) = safe_relative {
            let rel = slash_path(&relative);
            let absolute = self.root.join(&relative);
            let confined_file = absolute
                .canonicalize()
                .is_ok_and(|canonical| canonical.starts_with(&self.root) && canonical.is_file());
            if confined_file {
                if let Some(file) = self.file_nodes.get(&rel) {
                    return Ok((argument, resolved(file.clone())));
                }
                let kind = if macro_name == "include" {
                    "file"
                } else {
                    "asset"
                };
                let id = self.id(kind, None, Some(&rel), None, macro_name);
                self.insert_node(GraphNode {
                    id: id.clone(),
                    kind: kind.into(),
                    locator: format!("file:{rel}"),
                    display_name: Some(rel.clone()),
                    properties: properties(json!({
                        "language": if macro_name == "include" { "rust" } else { "data" },
                        "path": rel,
                        "included_by_macro": macro_name
                    })),
                })?;
                return Ok((argument, resolved(id)));
            }
        }
        let reason = "included path is missing or outside the scan root";
        self.reasons.insert("include-path-unavailable".into());
        self.add_diagnostic(
            DiagnosticSeverity::Warning,
            "RUST_INCLUDE_PATH_UNAVAILABLE",
            reason,
            Some(source_path),
            Some(source_evidence(
                source_path,
                span,
                "confined include boundary",
            )),
            &format!(
                "{source_path}:{}:{}:{}:{}:{macro_name}",
                span.start_line, span.start_column, span.end_line, span.end_column
            ),
        );
        let unknown = self.unknown_node("include", &argument, source_path, span, reason)?;
        Ok((argument, unresolved(unknown, reason)))
    }

    #[allow(clippy::too_many_arguments)]
    fn add_site(
        &mut self,
        source: &str,
        site_kind: &str,
        specifier: &str,
        edge_kind: &str,
        condition: Condition,
        resolution: TargetResolution,
        evidence: Evidence,
    ) -> Result<String> {
        let condition = condition.canonicalize();
        let language_identity = format!(
            "site:{source}:{site_kind}:{specifier}:{}:{}:{}:{}:{}:{}",
            evidence.path.as_deref().unwrap_or(""),
            evidence.start_line.unwrap_or(0),
            evidence.start_column.unwrap_or(0),
            evidence.end_line.unwrap_or(0),
            evidence.end_column.unwrap_or(0),
            condition.render()
        );
        let site_id = self.id(
            "site",
            None,
            evidence.path.as_deref(),
            Some(&self.profile.id),
            &language_identity,
        );
        let site = DependencySite {
            id: site_id.clone(),
            source: source.into(),
            kind: site_kind.into(),
            specifier: specifier.into(),
            resolution_status: resolution.status,
            target_ids: resolution.target_ids.clone(),
            profile_id: self.profile.id.clone(),
            condition: condition.clone(),
            precision: resolution.precision,
            reason: resolution.reason,
            evidence: vec![evidence.clone()],
        };
        match self.sites.get(&site_id) {
            Some(existing) if existing != &site => bail!("conflicting site ID {site_id}"),
            Some(_) => {}
            None => {
                self.sites.insert(site_id.clone(), site);
            }
        }
        for target in resolution.target_ids {
            let edge_id = self.id(
                "edge",
                None,
                evidence.path.as_deref(),
                Some(&self.profile.id),
                &format!("site:{site_id}:{edge_kind}:{target}"),
            );
            self.syntax_site_edges
                .entry(site_id.clone())
                .or_default()
                .insert(edge_id.clone());
            self.insert_edge(GraphEdge {
                id: edge_id,
                source: source.into(),
                target,
                kind: edge_kind.into(),
                site_id: Some(site_id.clone()),
                phase: Phase::Source,
                environment: Some("host".into()),
                profile_id: self.profile.id.clone(),
                condition: condition.clone(),
                resolution_status: resolution.status,
                precision: resolution.precision,
                generated: false,
                // Shares the site's evidence until the edge is emitted (#578).
                evidence: Vec::new(),
            })?;
        }
        Ok(site_id)
    }

    fn add_structural_edge(
        &mut self,
        source: &str,
        target: &str,
        kind: &str,
        condition: Condition,
        evidence: Evidence,
    ) -> Result<()> {
        let condition = condition.canonicalize();
        let id = self.id(
            "edge",
            None,
            evidence.path.as_deref(),
            Some(&self.profile.id),
            &format!("structural:{source}:{kind}:{target}:{}", condition.render()),
        );
        self.insert_edge(GraphEdge {
            id,
            source: source.into(),
            target: target.into(),
            kind: kind.into(),
            site_id: None,
            phase: Phase::Source,
            environment: Some("host".into()),
            profile_id: self.profile.id.clone(),
            condition,
            resolution_status: ResolutionStatus::Resolved,
            precision: Precision::Exact,
            generated: false,
            evidence: vec![evidence],
        })
    }

    fn external_node(
        &mut self,
        locator: &str,
        display_name: &str,
        version: Option<&str>,
    ) -> Result<String> {
        let id = self.id(
            "external_system",
            Some(locator),
            None,
            None,
            "cargo-external",
        );
        self.insert_node(GraphNode {
            id: id.clone(),
            kind: "external_system".into(),
            locator: locator.into(),
            display_name: Some(display_name.into()),
            properties: properties(json!({
                "ecosystem": "cargo",
                "version": version
            })),
        })?;
        Ok(id)
    }

    fn unknown_node(
        &mut self,
        kind: &str,
        specifier: &str,
        path: &str,
        span: SourceSpan,
        reason: &str,
    ) -> Result<String> {
        let id = self.id(
            "unknown_target",
            None,
            Some(path),
            Some(&self.profile.id),
            &format!(
                "{kind}:{specifier}:{}:{}",
                span.start_line, span.start_column
            ),
        );
        self.insert_node(GraphNode {
            id: id.clone(),
            kind: "unknown_target".into(),
            locator: format!("unknown:rust:{kind}:{specifier}"),
            display_name: Some(specifier.into()),
            properties: properties(json!({"reason": reason, "site_kind": kind})),
        })?;
        Ok(id)
    }

    fn insert_node(&mut self, node: GraphNode) -> Result<()> {
        if let Some(existing) = self.nodes.get(&node.id) {
            if existing != &node {
                bail!("conflicting node ID {}", node.id);
            }
        } else {
            self.nodes.insert(node.id.clone(), node);
        }
        Ok(())
    }

    fn insert_edge(&mut self, edge: GraphEdge) -> Result<()> {
        if let Some(existing) = self.edges.get_mut(&edge.id) {
            let mut existing_without_evidence = existing.clone();
            existing_without_evidence.evidence.clear();
            let mut edge_without_evidence = edge.clone();
            edge_without_evidence.evidence.clear();
            if existing_without_evidence != edge_without_evidence
                || existing.evidence.is_empty() != edge.evidence.is_empty()
            {
                // An edge either shares its site's evidence (empty) or owns
                // evidence; mixing both would change what it emits.
                bail!("conflicting edge ID {}", edge.id);
            }
            for evidence in edge.evidence {
                if !existing.evidence.contains(&evidence) {
                    existing.evidence.push(evidence);
                }
            }
            existing.evidence.sort_by_key(|evidence| {
                serde_json::to_string(evidence).expect("evidence is serializable")
            });
        } else {
            self.edges.insert(edge.id.clone(), edge);
        }
        Ok(())
    }

    fn id(
        &self,
        namespace: &str,
        package_locator: Option<&str>,
        relative_path: Option<&str>,
        profile_id: Option<&str>,
        language_identity: &str,
    ) -> String {
        stable_id(
            namespace,
            &StableIdInput {
                repository_identity: self.repository_identity.clone(),
                workspace_identity: Some(self.repository_identity.clone()),
                package_locator: package_locator.map(str::to_owned),
                relative_path: relative_path.map(str::to_owned),
                profile_id: profile_id.map(str::to_owned),
                language_identity: Some(language_identity.into()),
            },
        )
    }

    fn ensure_file_coverage(&mut self, path: &str) {
        self.files.entry(path.into()).or_insert(FileCoverage {
            path: path.into(),
            discovered_sites: 0,
            emitted_sites: 0,
            skipped: false,
            reason: None,
        });
    }

    fn increment_file_site(&mut self, path: &str) {
        self.ensure_file_coverage(path);
        let file = self.files.get_mut(path).expect("file was inserted");
        file.discovered_sites += 1;
        file.emitted_sites += 1;
    }

    fn mark_file_skipped(&mut self, path: &str, reason: &str) {
        self.ensure_file_coverage(path);
        let file = self.files.get_mut(path).expect("file was inserted");
        if !file.skipped {
            // Reserve one explicit ledger item for syntax/dependencies that
            // could not be inventoried. Existing emitted sites remain intact,
            // yielding discovered = emitted + skipped in the protocol event.
            file.discovered_sites += 1;
        }
        file.skipped = true;
        file.reason = Some(reason.into());
        self.reasons.insert("file-skipped".into());
    }

    #[allow(clippy::too_many_arguments)]
    fn add_aggregated_diagnostic(
        &mut self,
        severity: DiagnosticSeverity,
        code: &str,
        message: &str,
        site_kind: &str,
        resolution_class: &str,
        remediation: &str,
        path: &str,
        site_id: &str,
        mut evidence: Evidence,
    ) {
        let key = format!("{code}:{site_kind}:{resolution_class}");
        evidence.properties.insert(
            "fallback_diagnostic_group".into(),
            Value::String(key.clone()),
        );
        evidence.properties.insert(
            "fallback_diagnostic_code".into(),
            Value::String(code.into()),
        );
        if let Some(site) = self.sites.get_mut(site_id) {
            for site_evidence in &mut site.evidence {
                site_evidence.properties.insert(
                    "fallback_diagnostic_group".into(),
                    Value::String(key.clone()),
                );
                site_evidence.properties.insert(
                    "fallback_diagnostic_code".into(),
                    Value::String(code.into()),
                );
            }
        }
        for edge_id in self.syntax_site_edges.get(site_id).into_iter().flatten() {
            let Some(edge) = self.edges.get_mut(edge_id) else {
                continue;
            };
            for edge_evidence in &mut edge.evidence {
                edge_evidence.properties.insert(
                    "fallback_diagnostic_group".into(),
                    Value::String(key.clone()),
                );
                edge_evidence.properties.insert(
                    "fallback_diagnostic_code".into(),
                    Value::String(code.into()),
                );
            }
        }
        let entry =
            self.aggregated_diagnostics
                .entry(key)
                .or_insert_with(|| AggregatedDiagnostic {
                    severity,
                    code: code.into(),
                    message: message.into(),
                    site_kind: site_kind.into(),
                    resolution_class: resolution_class.into(),
                    remediation: remediation.into(),
                    occurrence_count: 0,
                    path_counts: BTreeMap::new(),
                    site_evidence: BTreeMap::new(),
                });
        entry.occurrence_count += 1;
        *entry.path_counts.entry(path.into()).or_default() += 1;
        entry
            .site_evidence
            .entry(site_id.into())
            .or_insert(evidence);
    }

    fn flush_aggregated_diagnostics(&mut self) {
        const REPRESENTATIVE_LIMIT: usize = 5;
        const PATH_REPRESENTATIVE_LIMIT: usize = 64;

        for aggregate in std::mem::take(&mut self.aggregated_diagnostics).into_values() {
            let affected_site_ids = aggregate.site_evidence.keys().cloned().collect::<Vec<_>>();
            let representative_site_ids = affected_site_ids
                .iter()
                .take(REPRESENTATIVE_LIMIT)
                .cloned()
                .collect::<Vec<_>>();
            let representative_evidence = aggregate
                .site_evidence
                .values()
                .take(REPRESENTATIVE_LIMIT)
                .cloned()
                .collect::<Vec<_>>();
            let representative_count = representative_evidence.len() as u64;
            let omitted_evidence_count = affected_site_ids
                .len()
                .saturating_sub(representative_evidence.len());
            let affected_site_ids_digest =
                ordered_string_digest(affected_site_ids.iter().map(String::as_str));
            let affected_path_counts_digest = ordered_path_counts_digest(&aggregate.path_counts);
            let affected_path_count = aggregate.path_counts.len();
            let affected_path_counts = aggregate
                .path_counts
                .iter()
                .take(PATH_REPRESENTATIVE_LIMIT)
                .map(|(path, count)| (path.clone(), *count))
                .collect::<BTreeMap<_, _>>();
            let diagnostic_group = format!(
                "{}:{}:{}",
                aggregate.code, aggregate.site_kind, aggregate.resolution_class
            );
            let id = self.id(
                "diagnostic",
                None,
                None,
                Some(&self.profile.id),
                &format!(
                    "aggregate:{}:{}:{}",
                    aggregate.code, aggregate.site_kind, aggregate.resolution_class
                ),
            );
            self.diagnostics.insert(
                id.clone(),
                Diagnostic {
                    id,
                    severity: aggregate.severity,
                    code: aggregate.code,
                    message: format!(
                        "{}; {} occurrence(s) remain preserved as dependency sites ({} representative source span(s) shown)",
                        aggregate.message, aggregate.occurrence_count, representative_count
                    ),
                    profile_id: Some(self.profile.id.clone()),
                    path: None,
                    start_line: None,
                    start_column: None,
                    end_line: None,
                    end_column: None,
                    evidence: representative_evidence,
                    properties: properties(json!({
                        "aggregation_contract": "rust-fallback-diagnostic-summary-v1",
                        "diagnostic_group": diagnostic_group,
                        "occurrence_count": aggregate.occurrence_count,
                        "affected_site_count": affected_site_ids.len(),
                        "affected_site_ids_digest": affected_site_ids_digest,
                        "affected_path_count": affected_path_count,
                        "affected_path_counts": affected_path_counts,
                        "affected_path_counts_digest": affected_path_counts_digest,
                        "path_representative_limit": PATH_REPRESENTATIVE_LIMIT,
                        "omitted_path_count": affected_path_count.saturating_sub(PATH_REPRESENTATIVE_LIMIT),
                        "affected_site_kind": aggregate.site_kind,
                        "resolution_class": aggregate.resolution_class,
                        "representative_site_ids": representative_site_ids,
                        "representative_limit": REPRESENTATIVE_LIMIT,
                        "omitted_evidence_count": omitted_evidence_count,
                        "remediation": aggregate.remediation,
                    })),
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_diagnostic(
        &mut self,
        severity: DiagnosticSeverity,
        code: &str,
        message: &str,
        path: Option<&str>,
        evidence: Option<Evidence>,
        identity: &str,
    ) {
        let id = self.id(
            "diagnostic",
            None,
            path,
            Some(&self.profile.id),
            &format!("{code}:{identity}"),
        );
        let (start_line, start_column, end_line, end_column) = evidence
            .as_ref()
            .map(|evidence| {
                (
                    evidence.start_line,
                    evidence.start_column,
                    evidence.end_line,
                    evidence.end_column,
                )
            })
            .unwrap_or((None, None, None, None));
        self.diagnostics.insert(
            id.clone(),
            Diagnostic {
                id,
                severity,
                code: code.into(),
                message: message.into(),
                profile_id: Some(self.profile.id.clone()),
                path: path.map(str::to_owned),
                start_line,
                start_column,
                end_line,
                end_column,
                evidence: evidence.into_iter().collect(),
                properties: Properties::new(),
            },
        );
    }
}

#[derive(Debug)]
struct DiscoveryFailure {
    path: String,
    reason: String,
}

fn skipped_ledger_path(relative: &str) -> String {
    format!("__depgraph_skipped__/{}", relative.trim_start_matches('/'))
}

fn confined_skipped_ledger_path(root: &Path, path: &Path, relative: &str) -> String {
    if path
        .canonicalize()
        .is_ok_and(|target| target.starts_with(root))
    {
        relative.to_owned()
    } else {
        skipped_ledger_path(relative)
    }
}

/// Reads a file, resolving its whole path right before. A directory that was
/// replaced since it was listed must not lead to a file outside `root`.
fn read_text_within(root: &Path, path: &Path) -> Result<String> {
    let canonical = canonical_file_within(root, path)?;
    read_confined_text(root, &canonical)
        .with_context(|| format!("read {}", relative_path(root, path)))
}

fn canonical_file_within(root: &Path, path: &Path) -> Result<PathBuf> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("canonicalize {}", path.display()))?;
    if !canonical.starts_with(root) || !canonical.is_file() {
        bail!(
            "{} resolves outside the canonical scan root or is not a regular file",
            path.display()
        );
    }
    Ok(canonical)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RustProfileSelection {
    rust_features: Vec<String>,
    rust_targets: Vec<String>,
    rust_mode: String,
}

struct DiscoveredManifests {
    documents: Vec<ManifestDocument>,
    failures: Vec<DiscoveryFailure>,
    walked_rust_sources: Option<Vec<PathBuf>>,
}

fn discover_manifests(
    root: &Path,
    inventory: Option<&RepositoryInventory>,
) -> Result<DiscoveredManifests> {
    let mut paths = Vec::new();
    let mut failures = Vec::new();
    let mut walked_rust_sources = inventory.is_none().then(Vec::new);
    let candidate_paths = if let Some(inventory) = inventory {
        inventory
            .paths()
            .map(|relative| root.join(relative))
            .collect::<Vec<_>>()
    } else {
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(scannable_entry)
            .map(|entry| entry.map(|entry| entry.into_path()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("walk Cargo manifests")?
    };
    for path in candidate_paths {
        if let Some(rust_sources) = walked_rust_sources.as_mut()
            && path.extension() == Some(OsStr::new("rs"))
        {
            rust_sources.push(path);
            continue;
        }
        if path.file_name() != Some(OsStr::new("Cargo.toml")) {
            continue;
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect Cargo manifest {}", path.display()));
            }
        };
        if metadata.is_file() {
            paths.push(path);
        } else if metadata.file_type().is_symlink() {
            let lexical = relative_path(root, &path);
            let confined = path
                .canonicalize()
                .is_ok_and(|target| target.starts_with(root));
            let ledger_path = if confined {
                lexical.clone()
            } else {
                slash_path(&Path::new("__depgraph_skipped__").join(&lexical))
            };
            failures.push(DiscoveryFailure {
                path: ledger_path,
                reason: format!(
                    "Cargo manifest {lexical} is a symbolic link and was not followed in safe mode"
                ),
            });
        } else {
            let lexical = relative_path(root, &path);
            failures.push(DiscoveryFailure {
                path: lexical.clone(),
                reason: format!("Cargo manifest {lexical} is not a regular file"),
            });
        }
    }
    paths.sort();
    let mut documents = Vec::new();
    for path in paths {
        let rel_path = relative_path(root, &path);
        let document = canonical_file_within(root, &path).and_then(|safe_path| {
            fs::read_to_string(&safe_path)
                .with_context(|| format!("read {rel_path}"))
                .and_then(|source| {
                    toml::from_str(&source).with_context(|| format!("parse {rel_path}"))
                })
                .map(|value| (safe_path, value))
        });
        match document {
            Ok((safe_path, value)) => {
                let dir = safe_path.parent().unwrap_or(root).to_path_buf();
                documents.push(ManifestDocument {
                    abs_path: safe_path,
                    rel_path,
                    rel_dir: relative_path(root, &dir),
                    dir,
                    value,
                });
            }
            Err(error) => failures.push(DiscoveryFailure {
                path: rel_path,
                reason: format!("{error:#}"),
            }),
        }
    }
    Ok(DiscoveredManifests {
        documents,
        failures,
        walked_rust_sources,
    })
}

fn cargo_ancestor_manifest_failed(
    root: &Path,
    entry: &ManifestDocument,
    failures: &[DiscoveryFailure],
) -> bool {
    let mut directory = entry.dir.as_path();
    loop {
        let candidate = directory.join("Cargo.toml");
        let relative = relative_path(root, &candidate);
        if failures.iter().any(|failure| {
            failure.path == relative || failure.path == skipped_ledger_path(&relative)
        }) {
            return true;
        }
        if directory == root {
            return false;
        }
        let Some(parent) = directory.parent().filter(|parent| parent.starts_with(root)) else {
            return false;
        };
        directory = parent;
    }
}

/// The first path of the package whose edition HIR does not support.
fn unsupported_edition(package: &Package) -> Option<(&str, &str)> {
    package
        .targets
        .iter()
        .map(|target| (target.src_path.as_str(), target.edition.as_str()))
        .chain([(package.manifest_path.as_str(), package.edition.as_str())])
        .find(|(_, edition)| !supported_rust_edition(edition))
}

/// The workspaces to leave out when they have no model together, so that one of
/// those that use the package of the failing path stays. When the path does not
/// tell, only the first workspace stays.
fn conflicting_workspaces(
    cargo: &CargoWorkspaces,
    workspaces: &BTreeSet<usize>,
    failing_path: Option<&str>,
) -> Vec<usize> {
    let users = failing_path.and_then(|path| {
        let package = cargo
            .packages
            .iter()
            .filter(|package| {
                package.rel_dir == "." || Path::new(path).starts_with(&package.rel_dir)
            })
            .max_by_key(|package| package.dir.components().count())?;
        let users: Vec<_> = workspaces
            .iter()
            .copied()
            .filter(|workspace| package.user_workspaces.contains(workspace))
            .collect();
        (users.len() > 1).then_some(users)
    });
    users
        .unwrap_or_else(|| workspaces.iter().copied().collect())
        .split_off(1)
}

/// The packages of some workspaces as the project model takes them, and the
/// position there of each package of `cargo`.
fn model_packages(
    cargo: &CargoWorkspaces,
    workspaces: &BTreeSet<usize>,
) -> (Vec<Package>, BTreeMap<usize, usize>) {
    let has_primary = workspaces.contains(&PRIMARY_WORKSPACE_INDEX);
    let mut packages = Vec::new();
    let mut model_indices = BTreeMap::new();
    for (index, package) in cargo.packages.iter().enumerate() {
        let mut users = package.user_workspaces.iter().copied();
        let Some(user) = users.find(|workspace| workspaces.contains(workspace)) else {
            continue;
        };
        let model_package = if workspaces.contains(&package.workspace_index) {
            package.clone()
        } else {
            // Without its own workspace it is only a path dependency, unless it
            // is shared and so has none.
            Package {
                is_analysis_root: package.is_analysis_root && package.is_shared,
                is_shared: package.is_shared || !has_primary || !package.is_in_primary_workspace,
                workspace_index: user,
                ..package.built_with(&cargo.workspaces[user].build_settings)
            }
        };
        model_indices.insert(index, packages.len());
        packages.push(Package {
            is_in_primary_workspace: package.is_in_primary_workspace && has_primary,
            ..model_package
        });
    }
    (packages, model_indices)
}

fn supported_rust_edition(edition: &str) -> bool {
    matches!(edition, "2015" | "2018" | "2021" | "2024")
}

fn rust_semantic_complete_eligible(profile: &Profile, coverage: &Coverage) -> bool {
    coverage.files_skipped == 0
        && coverage.reasons.is_empty()
        && coverage.unsupported_syntax == 0
        && coverage.candidates == 0
        && coverage.external == 0
        && coverage.unresolved == 0
        && !coverage.project_code_executed
        && profile.properties.get("analysis").and_then(Value::as_str)
            == Some("syntax+hir-imports-types-calls")
        && profile
            .properties
            .get("analysis_backend")
            .and_then(Value::as_str)
            == Some("static-syntax+rust-analyzer-hir")
        && profile
            .properties
            .get("rust_hir_backend")
            .and_then(Value::as_str)
            == Some("rust-analyzer-hir")
        && profile
            .properties
            .get("rust_hir_status")
            .and_then(Value::as_str)
            == Some("import-type-call-graph-emitted")
        && profile
            .properties
            .get("rust_hir_project_model")
            .and_then(Value::as_str)
            == Some("ready")
        && profile
            .properties
            .get("rust_hir_sysroot_status")
            .and_then(Value::as_str)
            == Some("attested")
        && profile
            .properties
            .get("rust_hir_sysroot_crate_count")
            .and_then(Value::as_u64)
            == Some(3)
        && profile
            .properties
            .get("rust_hir_project_external_count")
            .and_then(Value::as_u64)
            == Some(0)
        && profile
            .properties
            .get("rust_hir_enable_gate")
            .and_then(Value::as_str)
            == Some(RELEASE_GATE_VERIFIED)
        && profile
            .properties
            .get("crate_graph_source")
            .and_then(Value::as_str)
            == Some("confined-cargo-metadata")
        && profile
            .properties
            .get("cargo_metadata_input")
            .and_then(Value::as_str)
            == Some("confined-mirror")
        && profile
            .properties
            .get("rust_hir_toolchain_status")
            .and_then(Value::as_str)
            == Some("compatible")
        && rust_toolchain_attestation_is_verified(profile)
        && profile
            .properties
            .get("proc_macro_expansion")
            .and_then(Value::as_str)
            == Some("disabled")
        && profile
            .properties
            .get("build_script_policy")
            .and_then(Value::as_str)
            == Some("disabled")
        && profile
            .properties
            .get("proc_macro_policy")
            .and_then(Value::as_str)
            == Some("disabled")
        && profile
            .properties
            .get("rust_hir_semantic_issue_count")
            .and_then(Value::as_u64)
            == Some(0)
        && profile
            .properties
            .get("project_code_executed")
            .and_then(Value::as_bool)
            == Some(false)
        && profile
            .properties
            .get("project_toolchain_executed")
            .and_then(Value::as_bool)
            == Some(false)
        && profile
            .properties
            .get("build_scripts_executed")
            .and_then(Value::as_bool)
            == Some(false)
        && profile
            .properties
            .get("proc_macros_executed")
            .and_then(Value::as_bool)
            == Some(false)
}

fn rust_toolchain_attestation_is_verified(profile: &Profile) -> bool {
    let Some(attestation) = profile
        .properties
        .get("rust_hir_toolchain_attestation")
        .and_then(Value::as_object)
    else {
        return false;
    };
    if attestation.get("contract").and_then(Value::as_str) != Some(TOOLCHAIN_SELECTION_CONTRACT)
        || attestation.get("status").and_then(Value::as_str) != Some("compatible")
    {
        return false;
    }
    let identity_matches = |tool: &str, commit: &str| {
        let Some(identity) = attestation.get(tool).and_then(Value::as_object) else {
            return false;
        };
        identity.get("release").and_then(Value::as_str) == Some(RUST_TOOLCHAIN_BASELINE)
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
    identity_matches("rustc", RUSTC_BASELINE_COMMIT)
        && identity_matches("cargo", CARGO_BASELINE_COMMIT)
        && attestation["rustc"]["host"] == attestation["cargo"]["host"]
}

fn configured_rust_release_gate() -> &'static str {
    rust_release_gate_from_env_value(std::env::var_os(RUST_RELEASE_GATE_ENV).as_deref())
}

fn rust_release_gate_from_env_value(value: Option<&OsStr>) -> &'static str {
    if value == Some(OsStr::new(RELEASE_GATE_VERIFIED)) {
        RELEASE_GATE_VERIFIED
    } else {
        RELEASE_GATE_PENDING
    }
}

fn rust_profile(
    cargo: &CargoWorkspaces,
    toolchain_probe: &RustToolchainSelection,
    hir_toolchain_status: ToolchainProbeStatus,
    declared_toolchain: Option<&str>,
    declared_toolchain_status: &str,
    toolchain_remediation: Option<&str>,
) -> Profile {
    let mut selection = std::env::var("DEPGRAPH_PROFILE_CONFIG")
        .ok()
        .and_then(|raw| serde_json::from_str::<RustProfileSelection>(&raw).ok())
        .unwrap_or_default();
    selection.rust_features = selection
        .rust_features
        .into_iter()
        .map(|feature| feature.trim().to_owned())
        .filter(|feature| !feature.is_empty())
        .collect();
    selection.rust_targets = selection
        .rust_targets
        .into_iter()
        .map(|target| target.trim().to_owned())
        .filter(|target| !target.is_empty())
        .collect();
    selection.rust_features.sort();
    selection.rust_features.dedup();
    selection.rust_targets.sort();
    selection.rust_targets.dedup();
    selection.rust_mode = match selection.rust_mode.trim() {
        "build" => "build",
        "test" => "test",
        _ => "check",
    }
    .into();
    let all_features = expanded_features(&cargo.packages, &selection.rust_features);
    let profile_packages = cargo
        .packages
        .iter()
        .filter(|package| package.is_in_primary_workspace);
    // The features identify the profile, also for the traces that name it, so
    // the other workspaces do not count.
    let features: Vec<_> = expanded_features(profile_packages, &selection.rust_features)
        .into_iter()
        .collect();
    let host_target = compiled_host_target();
    let selected_target = if selection.rust_targets.is_empty() {
        host_target.clone()
    } else {
        selection.rust_targets.join(",")
    };
    let id = rust_profile_id(
        &host_target,
        &selected_target,
        &selection.rust_features,
        &features,
        &selection.rust_targets,
        &selection.rust_mode,
    );
    let mut profile_properties = properties(json!({
        "analysis": "syntax",
        "analysis_backend": "static-syntax",
        "rust_hir_backend": "disabled",
        "rust_hir_status": "not-invoked",
        "rust_hir_scaffold": "available",
        "rust_hir_project_model": if hir_toolchain_status == ToolchainProbeStatus::Compatible {
            "pending"
        } else {
            "not-invoked"
        },
        "rust_hir_enable_gate": if hir_toolchain_status == ToolchainProbeStatus::Compatible {
            "semantic-emission-pending"
        } else {
            "toolchain-unsupported"
        },
        "rust_hir_project_file_count": 0,
        "rust_hir_project_crate_count": 0,
        "rust_hir_project_external_count": 0,
        "rust_hir_semantic_node_count": 0,
        "rust_hir_semantic_relation_count": 0,
        "rust_hir_semantic_site_count": 0,
        "rust_hir_semantic_call_site_count": 0,
        "rust_hir_semantic_issue_count": 0,
        "rust_hir_cfg_profile": "debug-unwind",
        "rust_hir_integration_policy": RUST_HIR_INTEGRATION_POLICY,
        "rust_analyzer_version": RUST_ANALYZER_CRATE_VERSION,
        "rust_analyzer_revision": RUST_ANALYZER_REVISION,
        "rust_analyzer_salsa_version": RUST_ANALYZER_SALSA_VERSION,
        "rust_toolchain_baseline": RUST_TOOLCHAIN_BASELINE,
        "rust_toolchain_probe_status": toolchain_probe.host_status().as_str(),
        "rust_hir_toolchain_status": hir_toolchain_status.as_str(),
        "rust_toolchain_declaration_status": declared_toolchain_status,
        "rust_toolchain_observed": toolchain_probe.host_as_value(),
        "cargo_metadata_input": "confined-mirror",
        "crate_graph_source_policy": "confined-cargo-metadata-or-static-manifest",
        "syntax_fallback": "enabled",
        "effective_target": selected_target,
        "host_target": host_target,
        "requested_features": selection.rust_features,
        "expanded_features": all_features,
        "configured_targets": selection.rust_targets,
        "rust_mode": selection.rust_mode,
        "build_scripts_executed": false,
        "proc_macros_executed": false,
        "build_script_policy": "disabled",
        "proc_macro_policy": "disabled",
        "proc_macro_expansion": "disabled",
        "project_code_executed": false,
        "project_toolchain_executed": false
    }));
    profile_properties.insert(
        "rust_hir_toolchain_selection".into(),
        Value::String(toolchain_probe.selection().into()),
    );
    profile_properties.insert(
        "rust_hir_toolchain_attestation".into(),
        toolchain_probe.attestation_as_value(),
    );
    profile_properties.insert(
        "rust_hir_toolchain_remediation".into(),
        toolchain_remediation.map_or(Value::Null, |value| Value::String(value.into())),
    );
    profile_properties.insert(
        "rust_hir_sysroot_status".into(),
        Value::String(
            if hir_toolchain_status == ToolchainProbeStatus::Compatible {
                "pending"
            } else {
                "not-invoked"
            }
            .into(),
        ),
    );
    profile_properties.insert("rust_hir_sysroot_file_count".into(), Value::from(0));
    profile_properties.insert("rust_hir_sysroot_crate_count".into(), Value::from(0));
    profile_properties.insert(
        "rust_hir_sysroot_contract_version".into(),
        Value::String(RUST_SYSROOT_CONTRACT_VERSION.into()),
    );
    profile_properties.insert(
        "rust_hir_sysroot_component_version".into(),
        Value::String(RUST_SYSROOT_COMPONENT_VERSION.into()),
    );
    profile_properties.insert(
        "rust_hir_sysroot_source_layout".into(),
        Value::String(RUST_SYSROOT_SOURCE_LAYOUT.into()),
    );
    Profile {
        id,
        language: "rust".into(),
        toolchain: Some(json!({
            "metadata_command": "cargo metadata --format-version 1 --no-deps --frozen --offline",
            "adapter_version": ADAPTER_VERSION,
            "hir_probe": toolchain_probe.attestation_as_value(),
            "host_probe": toolchain_probe.host_as_value(),
            "declared_toolchain": declared_toolchain,
            "declared_toolchain_status": declared_toolchain_status,
        })),
        command: Some(selection.rust_mode.clone()),
        target: Some(selected_target.clone()),
        features,
        environment: BTreeMap::from([
            ("cargo.frozen".into(), Value::Bool(true)),
            ("cargo.offline".into(), Value::Bool(true)),
            (
                "rust.host_target".into(),
                Value::String(host_target.clone()),
            ),
            ("safe_mode".into(), Value::Bool(true)),
        ]),
        source_revision: None,
        properties: profile_properties,
    }
}

fn rust_profile_id(
    host_target: &str,
    effective_target: &str,
    requested_features: &[String],
    expanded_features: &[String],
    configured_targets: &[String],
    rust_mode: &str,
) -> String {
    stable_id_from_value(
        "profile",
        &json!({
            "language": "rust",
            "analysis": "syntax",
            "command": rust_mode,
            "safe_mode": true,
            "host_target": host_target,
            "effective_target": effective_target,
            "requested_features": requested_features,
            "expanded_features": expanded_features,
            "configured_targets": configured_targets,
        }),
    )
}

fn compiled_host_target() -> String {
    let architecture = std::env::consts::ARCH;
    let operating_system = std::env::consts::OS;
    match operating_system {
        "macos" => format!("{architecture}-apple-darwin"),
        "ios" => format!("{architecture}-apple-ios"),
        "android" => format!("{architecture}-linux-android"),
        "windows" => {
            let environment = if cfg!(target_env = "msvc") {
                "msvc"
            } else if cfg!(target_env = "gnu") {
                "gnu"
            } else {
                "unknown"
            };
            format!("{architecture}-pc-windows-{environment}")
        }
        "linux" => {
            let environment = if cfg!(target_env = "musl") {
                "musl"
            } else if cfg!(target_env = "gnu") {
                "gnu"
            } else if cfg!(target_env = "uclibc") {
                "uclibc"
            } else {
                "unknown"
            };
            format!("{architecture}-unknown-linux-{environment}")
        }
        "freebsd" | "netbsd" | "openbsd" | "dragonfly" | "solaris" | "illumos" => {
            format!("{architecture}-unknown-{operating_system}")
        }
        _ => format!("{architecture}-unknown-{operating_system}"),
    }
}

fn target_scope(target: &crate::manifest::Target) -> String {
    format!("{}:{}", target.kind, target.name)
}

fn child_directory_from_file_name(source_rel_path: &str) -> ChildModuleDirectory {
    match Path::new(source_rel_path)
        .file_name()
        .and_then(OsStr::to_str)
    {
        Some("lib.rs" | "main.rs" | "mod.rs") => ChildModuleDirectory::Beside,
        _ => ChildModuleDirectory::NamedAfterFile,
    }
}

/// The files that rustc would read for an out-of-line `mod` declaration.
///
/// A `#[path]` directly in a file, on a declaration or on an inline module, is
/// relative to the directory of the file even when the file has a directory
/// named after it.
fn module_file_candidates(
    source_rel_path: &str,
    child_directory: ChildModuleDirectory,
    name: &str,
    inline_ancestors: &[String],
    inline_ancestor_paths: &[Option<String>],
    path_override: Option<&str>,
) -> Vec<ModuleFileCandidate> {
    let source_path = Path::new(source_rel_path);
    let mut directory = source_path.parent().unwrap_or(Path::new("")).to_path_buf();
    let outermost_path = inline_ancestor_paths
        .first()
        .map_or(path_override, Option::as_deref);
    if child_directory == ChildModuleDirectory::NamedAfterFile && outermost_path.is_none() {
        directory.extend(source_path.file_stem());
    }
    for (ancestor, ancestor_path) in inline_ancestors.iter().zip(inline_ancestor_paths) {
        directory.push(ancestor_path.as_deref().unwrap_or(ancestor));
    }
    let candidate = |path: PathBuf, child_directory| ModuleFileCandidate {
        rel_path: slash_path(&normalize_path(&path)),
        child_directory,
    };
    if let Some(path_override) = path_override {
        return vec![candidate(
            directory.join(path_override),
            ChildModuleDirectory::Beside,
        )];
    }
    vec![
        candidate(
            directory.join(format!("{name}.rs")),
            ChildModuleDirectory::NamedAfterFile,
        ),
        candidate(
            directory.join(name).join("mod.rs"),
            ChildModuleDirectory::Beside,
        ),
    ]
}

fn inferred_module_contexts(package: &Package, source_rel_path: &str) -> BTreeSet<ModuleContext> {
    let source = Path::new(source_rel_path);
    let mut contexts = BTreeSet::new();
    for target in &package.targets {
        let target_path = Path::new(&target.src_path);
        if source == target_path {
            contexts.insert(ModuleContext {
                scope: target_scope(target),
                path: Vec::new(),
            });
            continue;
        }
        let Some(root) = target_path.parent() else {
            continue;
        };
        let Ok(relative) = source.strip_prefix(root) else {
            continue;
        };
        let mut path: Vec<String> = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(value) => Some(value.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        let Some(file_name) = path.pop() else {
            continue;
        };
        if file_name != "mod.rs" {
            let stem = Path::new(&file_name)
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if stem.is_empty() {
                continue;
            }
            path.push(stem);
        }
        contexts.insert(ModuleContext {
            scope: target_scope(target),
            path,
        });
    }
    if contexts.is_empty() {
        let package_root = Path::new(&package.rel_dir);
        let relative = source.strip_prefix(package_root).unwrap_or(source);
        let mut path: Vec<String> = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(value) => Some(value.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if let Some(file_name) = path.pop()
            && file_name != "mod.rs"
        {
            path.push(
                Path::new(&file_name)
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        contexts.insert(ModuleContext {
            scope: format!("package:{}", package.name),
            path,
        });
    }
    contexts
}

/// What the workspaces do with the package of a manifest.
#[derive(Clone, Copy)]
enum PackageUse {
    /// With the index of the package.
    Built(usize),
    Vendored,
    Unlisted,
    /// The manifest has no package, only a workspace.
    NoPackage,
}

/// How each package is used, by its directory.
fn package_uses(cargo: &CargoWorkspaces) -> HashMap<&Path, PackageUse> {
    let mut uses = HashMap::new();
    // The packages come last, because most of these manifests have one.
    for (documents, package_use) in [
        (&cargo.documents, PackageUse::NoPackage),
        (&cargo.vendored_documents, PackageUse::Vendored),
        (&cargo.unlisted_documents, PackageUse::Unlisted),
    ] {
        uses.extend(
            documents
                .iter()
                .map(|document| (document.dir.as_path(), package_use)),
        );
    }
    uses.extend(
        cargo
            .packages
            .iter()
            .enumerate()
            .map(|(index, package)| (package.dir.as_path(), PackageUse::Built(index))),
    );
    uses
}

fn package_locator(package: &Package) -> String {
    format!(
        "cargo:{}@{}#{}",
        package.name, package.version, package.rel_dir
    )
}

/// The name a non-glob `use` leaf or `extern crate` binds, if any.
fn use_binding_name(target_specifier: &str, alias: Option<&str>) -> Option<String> {
    let name = match alias {
        Some(alias) => alias,
        None => target_specifier.rsplit("::").next()?,
    }
    .trim_start_matches("r#");
    (!name.is_empty() && !matches!(name, "_" | "self" | "super" | "crate")).then(|| name.to_owned())
}

fn syntax_import_bindings(occurrences: &[Occurrence]) -> HashMap<String, Vec<SyntaxImportBinding>> {
    let mut bindings_by_name: HashMap<String, Vec<SyntaxImportBinding>> = HashMap::new();
    for occurrence in occurrences {
        let Occurrence::Use {
            target_specifier,
            alias,
            glob: false,
            module_scope: true,
            inline_ancestors,
            condition,
            span,
            ..
        } = occurrence
        else {
            continue;
        };
        let local_name = alias.as_deref().unwrap_or_else(|| {
            target_specifier
                .rsplit("::")
                .find(|part| !part.is_empty())
                .unwrap_or(target_specifier)
        });
        if local_name.is_empty() || local_name == "_" {
            continue;
        }
        let local_name = local_name.trim_start_matches("r#").to_owned();
        bindings_by_name
            .entry(local_name.clone())
            .or_default()
            .push(SyntaxImportBinding {
                local_name,
                target_specifier: target_specifier.clone(),
                inline_ancestors: inline_ancestors.clone(),
                condition: condition.clone(),
                span: *span,
            });
    }
    for bindings in bindings_by_name.values_mut() {
        bindings.sort_by(|left, right| {
            (
                &left.inline_ancestors,
                &left.local_name,
                left.condition.render(),
                &left.target_specifier,
                left.span,
            )
                .cmp(&(
                    &right.inline_ancestors,
                    &right.local_name,
                    right.condition.render(),
                    &right.target_specifier,
                    right.span,
                ))
        });
        bindings.dedup();
    }
    bindings_by_name
}

fn condition_implies(assumption: &Condition, required: &Condition) -> bool {
    condition_implies_canonical(&assumption.canonicalized(), &required.canonicalized())
}

fn condition_implies_canonical(assumption: &Condition, required: &Condition) -> bool {
    if assumption == required {
        return true;
    }
    if matches!(
        required,
        Condition::All { conditions } if conditions.is_empty()
    ) {
        return true;
    }
    if matches!(
        assumption,
        Condition::Any { conditions } if conditions.is_empty()
    ) || matches!(
        assumption,
        Condition::In { values, .. } if values.is_empty()
    ) {
        return true;
    }
    match required {
        Condition::All { conditions } => conditions
            .iter()
            .all(|required| condition_implies_canonical(assumption, required)),
        Condition::Any { conditions } => conditions
            .iter()
            .any(|required| condition_implies_canonical(assumption, required)),
        _ => match assumption {
            Condition::All { conditions } => conditions
                .iter()
                .any(|assumption| condition_implies_canonical(assumption, required)),
            Condition::Any { conditions } => conditions
                .iter()
                .all(|assumption| condition_implies_canonical(assumption, required)),
            Condition::Eq {
                key: assumption_key,
                value,
            } => match required {
                Condition::In {
                    key: required_key,
                    values,
                } => assumption_key == required_key && values.contains(value),
                Condition::Defined { key } => assumption_key == key,
                _ => false,
            },
            Condition::In {
                key: assumption_key,
                values: assumption_values,
            } => match required {
                Condition::In {
                    key: required_key,
                    values: required_values,
                } => {
                    assumption_key == required_key
                        && assumption_values
                            .iter()
                            .all(|value| required_values.contains(value))
                }
                Condition::Defined { key } => assumption_key == key,
                _ => false,
            },
            Condition::Not {
                condition: assumption,
            } => match required {
                Condition::Not {
                    condition: required,
                } => condition_implies_canonical(required, assumption),
                _ => false,
            },
            Condition::Defined { .. } => false,
        },
    }
}

fn syntax_mentions_attribute(syntax: &syn::File, name: &str) -> bool {
    fn meta_mentions(meta: &syn::Meta, name: &str) -> bool {
        if meta.path().is_ident(name) {
            return true;
        }
        let syn::Meta::List(list) = meta else {
            return false;
        };
        list.parse_args_with(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
        )
        .is_ok_and(|nested| nested.iter().any(|meta| meta_mentions(meta, name)))
    }

    fn items_mention(items: &[syn::Item], name: &str) -> bool {
        items.iter().any(|item| {
            let syn::Item::Mod(module) = item else {
                return false;
            };
            module
                .attrs
                .iter()
                .any(|attr| meta_mentions(&attr.meta, name))
                || module
                    .content
                    .as_ref()
                    .is_some_and(|(_, items)| items_mention(items, name))
        })
    }

    syntax
        .attrs
        .iter()
        .any(|attr| meta_mentions(&attr.meta, name))
        || items_mention(&syntax.items, name)
}

fn rust_prelude_type(name: &str, edition: &str, policy: RustPreludePolicy) -> bool {
    if !policy.implicit {
        return false;
    }
    let base = matches!(
        name,
        "AsMut"
            | "AsRef"
            | "AsyncFn"
            | "AsyncFnMut"
            | "AsyncFnOnce"
            | "Clone"
            | "Copy"
            | "Default"
            | "DoubleEndedIterator"
            | "Drop"
            | "Eq"
            | "ExactSizeIterator"
            | "Extend"
            | "Fn"
            | "FnMut"
            | "FnOnce"
            | "From"
            | "Into"
            | "IntoIterator"
            | "Iterator"
            | "Option"
            | "Ord"
            | "PartialEq"
            | "PartialOrd"
            | "Result"
            | "Send"
            | "Sized"
            | "Sync"
            | "Unpin"
    );
    let edition_2021 = matches!(edition, "2021" | "2024")
        && matches!(name, "FromIterator" | "TryFrom" | "TryInto");
    let edition_2024 = edition == "2024" && matches!(name, "Future" | "IntoFuture");
    let std_only = policy.std && matches!(name, "Box" | "String" | "ToOwned" | "ToString" | "Vec");
    base || edition_2021 || edition_2024 || std_only
}

/// Chooses the `hir_required` remediation from the recorded HIR state.
///
/// The cause of a syntax-only run must be fixed before HIR can return; when
/// the toolchain is also incompatible, both remediations are reported with
/// the one for the syntax-only run first. The toolchain part reuses the
/// declaration-specific `rust_hir_toolchain_remediation` in the profile.
fn hir_required_remediation(hir_skip: Option<&HirSkipRecord>, properties: &Properties) -> String {
    let Some(HirSkipRecord { remediation, .. }) = hir_skip.copied() else {
        return TOOLCHAIN_REMEDIATION.to_owned();
    };
    let toolchain_compatible = properties
        .get("rust_hir_toolchain_status")
        .and_then(Value::as_str)
        == Some("compatible");
    if toolchain_compatible {
        return remediation.to_owned();
    }
    let toolchain_remediation = properties
        .get("rust_hir_toolchain_remediation")
        .and_then(Value::as_str)
        .unwrap_or(TOOLCHAIN_REMEDIATION);
    format!("{remediation}; also {toolchain_remediation}")
}

fn syntax_fallback_summary<'a>(
    sites: impl Iterator<Item = &'a DependencySite>,
    hir_required_remediation: &str,
) -> Value {
    let mut class_counts = BTreeMap::<String, u64>::new();
    let mut site_kind_counts = BTreeMap::<String, u64>::new();
    let mut unresolved_by_kind = BTreeMap::<String, u64>::new();
    let mut hir_refined_site_count = 0_u64;

    for site in sites {
        if site
            .evidence
            .first()
            .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic)
        {
            hir_refined_site_count += 1;
            continue;
        }
        *site_kind_counts.entry(site.kind.clone()).or_default() += 1;
        let resolution_class = if site.resolution_status != ResolutionStatus::Unresolved {
            "syntax_proven"
        } else if site.evidence.iter().any(|evidence| {
            evidence
                .properties
                .get("fallback_resolution_class")
                .and_then(Value::as_str)
                == Some("macro_execution_required")
        }) {
            "macro_execution_required"
        } else {
            "hir_required"
        };
        *class_counts.entry(resolution_class.into()).or_default() += 1;
        if site.resolution_status == ResolutionStatus::Unresolved {
            *unresolved_by_kind.entry(site.kind.clone()).or_default() += 1;
        }
    }

    json!({
        "contract": "rust-syntax-fallback-summary-v1",
        "resolution_class_counts": class_counts,
        "site_kind_counts": site_kind_counts,
        "unresolved_by_kind": unresolved_by_kind,
        "hir_refined_site_count": hir_refined_site_count,
        "remediation": {
            "hir_required": hir_required_remediation,
            "macro_execution_required": "safe scan intentionally does not execute macro, build-script, or project code; inspect the preserved sites or use an explicitly authorized build observation",
        },
    })
}

fn resolved(target: String) -> TargetResolution {
    TargetResolution {
        target_ids: vec![target],
        status: ResolutionStatus::Resolved,
        precision: Precision::Exact,
        reason: None,
    }
}

fn external(target: String) -> TargetResolution {
    TargetResolution {
        target_ids: vec![target],
        status: ResolutionStatus::External,
        precision: Precision::Exact,
        reason: None,
    }
}

fn unresolved(target: String, reason: &str) -> TargetResolution {
    TargetResolution {
        target_ids: vec![target],
        status: ResolutionStatus::Unresolved,
        precision: Precision::Heuristic,
        reason: Some(reason.into()),
    }
}

fn source_evidence(path: &str, span: SourceSpan, detail: &str) -> Evidence {
    Evidence {
        kind: EvidenceKind::Source,
        extractor: EXTRACTOR.into(),
        extractor_version: ADAPTER_VERSION.into(),
        path: Some(path.into()),
        start_line: Some(span.start_line),
        start_column: Some(span.start_column),
        end_line: Some(span.end_line),
        end_column: Some(span.end_column),
        detail: (!detail.is_empty()).then(|| detail.into()),
        properties: Properties::new(),
    }
}

fn default_span() -> SourceSpan {
    SourceSpan {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RustToolchainDeclaration {
    Absent,
    Valid { path: String, channel: String },
    Invalid { path: String, reason: String },
}

impl RustToolchainDeclaration {
    fn status(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Valid { .. } => "valid",
            Self::Invalid { .. } => "invalid",
        }
    }

    fn channel(&self) -> Option<&str> {
        match self {
            Self::Valid { channel, .. } => Some(channel),
            Self::Absent | Self::Invalid { .. } => None,
        }
    }

    fn path(&self) -> Option<&str> {
        match self {
            Self::Valid { path, .. } | Self::Invalid { path, .. } => Some(path),
            Self::Absent => None,
        }
    }

    fn rejection_reason(&self) -> Option<String> {
        match self {
            Self::Valid { channel, .. } if !is_rust_release_channel(channel) => Some(format!(
                "repository toolchain declaration {channel} does not name a Rust release channel"
            )),
            Self::Invalid { reason, .. } => Some(format!(
                "repository toolchain declaration is invalid: {reason}"
            )),
            Self::Absent | Self::Valid { .. } => None,
        }
    }
}

fn rust_hir_toolchain_remediation(
    declaration: &RustToolchainDeclaration,
    status: ToolchainProbeStatus,
) -> Option<String> {
    if status == ToolchainProbeStatus::Compatible {
        return None;
    }
    Some(match declaration {
        RustToolchainDeclaration::Valid { channel, .. } if !is_rust_release_channel(channel) => {
            "declare a Rust release channel only if source compatibility is verified; otherwise keep the explicit syntax fallback"
                .to_owned()
        }
        RustToolchainDeclaration::Invalid { .. } => {
            "repair the confined rust-toolchain declaration before enabling HIR".to_owned()
        }
        RustToolchainDeclaration::Absent | RustToolchainDeclaration::Valid { .. } => {
            TOOLCHAIN_REMEDIATION.to_owned()
        }
    })
}

/// Whether Rustup reads `channel` in a toolchain file as a Rust release:
/// `stable`, `beta`, `nightly` or a version, then an optional date. Any other
/// name, such as `nightly-fork`, is a custom toolchain, whose language and
/// standard library are unknown. Rustup rejects a host in a toolchain file.
fn is_rust_release_channel(channel: &str) -> bool {
    let mut parts = channel.split('-').peekable();
    let release = parts.next().unwrap_or_default();
    if !matches!(release, "stable" | "beta" | "nightly") {
        if !is_rust_version(release) {
            return false;
        }
        parts.next_if(|part| is_beta_tag(part));
    }
    match parts.collect::<Vec<_>>().as_slice() {
        [] => true,
        [year, month, day] => {
            has_digits(year, 4..=4) && has_digits(month, 2..=2) && has_digits(day, 2..=2)
        }
        _ => false,
    }
}

fn is_rust_version(release: &str) -> bool {
    match release.split('.').collect::<Vec<_>>().as_slice() {
        [major, minor] => has_digits(major, 1..=1) && has_digits(minor, 1..=3),
        [major, minor, patch] => {
            has_digits(major, 1..=1) && has_digits(minor, 1..=3) && has_digits(patch, 1..=2)
        }
        _ => false,
    }
}

fn is_beta_tag(tag: &str) -> bool {
    match tag.split_once('.') {
        None => tag == "beta",
        Some((name, number)) => name == "beta" && has_digits(number, 1..=2),
    }
}

fn has_digits(text: &str, count: std::ops::RangeInclusive<usize>) -> bool {
    count.contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The toolchain declaration closest to a manifest, below the scan root.
fn nested_rust_toolchain(root: &Path, manifest_path: &str) -> RustToolchainDeclaration {
    root.join(manifest_path)
        .ancestors()
        .skip(1)
        .take_while(|directory| *directory != root && directory.starts_with(root))
        .map(|directory| declared_rust_toolchain(root, directory))
        .find(|declaration| *declaration != RustToolchainDeclaration::Absent)
        .unwrap_or(RustToolchainDeclaration::Absent)
}

fn declared_rust_toolchain(root: &Path, directory: &Path) -> RustToolchainDeclaration {
    // Rustup prefers the name without an extension when both exist.
    for name in ["rust-toolchain", "rust-toolchain.toml"] {
        let candidate = directory.join(name);
        let path = relative_path(root, &candidate);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return RustToolchainDeclaration::Invalid {
                    path,
                    reason: "metadata could not be read".into(),
                };
            }
        }
        let canonical = match candidate.canonicalize() {
            Ok(canonical) => canonical,
            Err(_) => {
                return RustToolchainDeclaration::Invalid {
                    path,
                    reason: "path could not be resolved".into(),
                };
            }
        };
        if !canonical.starts_with(root) || !canonical.is_file() {
            return RustToolchainDeclaration::Invalid {
                path,
                reason: "path resolves outside the scan root or is not a regular file".into(),
            };
        }
        let source = match fs::read_to_string(canonical) {
            Ok(source) => source,
            Err(_) => {
                return RustToolchainDeclaration::Invalid {
                    path,
                    reason: "file is unreadable or is not UTF-8".into(),
                };
            }
        };
        // Rustup also reads TOML from `rust-toolchain`, unless it is one line.
        let declared = if name.ends_with(".toml") || source.lines().count() > 1 {
            let parsed = match toml::from_str::<toml::Value>(&source) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return RustToolchainDeclaration::Invalid {
                        path,
                        reason: "TOML is malformed".into(),
                    };
                }
            };
            match parsed
                .get("toolchain")
                .and_then(|toolchain| toolchain.get("channel"))
                .and_then(toml::Value::as_str)
                .map(str::trim)
                .filter(|channel| !channel.is_empty())
            {
                Some(channel) => channel.to_owned(),
                None => {
                    return RustToolchainDeclaration::Invalid {
                        path,
                        reason: "toolchain.channel is missing or empty".into(),
                    };
                }
            }
        } else {
            source.trim().to_owned()
        };
        if declared.is_empty() {
            return RustToolchainDeclaration::Invalid {
                path,
                reason: "toolchain channel is empty".into(),
            };
        }
        return RustToolchainDeclaration::Valid {
            path,
            channel: declared,
        };
    }
    RustToolchainDeclaration::Absent
}

fn relative_path(root: &Path, path: &Path) -> String {
    slash_path(path.strip_prefix(root).unwrap_or(path))
}

fn scannable_entry(entry: &DirEntry) -> bool {
    if entry.file_type().is_symlink() {
        // Manifest and Rust source links still need to reach discovery so the
        // coverage ledger can report that safe mode deliberately refused to
        // follow them.
        return entry.file_name() == OsStr::new("Cargo.toml")
            || entry.path().extension() == Some(OsStr::new("rs"));
    }
    if !entry.file_type().is_dir() {
        return true;
    }
    !matches!(
        entry.file_name().to_string_lossy().as_ref(),
        ".git"
            | ".hg"
            | ".svn"
            | "target"
            | "node_modules"
            | ".next"
            | "dist"
            | "build"
            | ".cache"
            | ".yarn"
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn core_inventory_excludes_ignored_nested_workspace() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::create_dir_all(root.path().join(".branches/feature/src")).unwrap();
        fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname='inventory'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(root.path().join("src/lib.rs"), "pub fn kept() {}\n").unwrap();
        fs::write(
            root.path().join(".branches/feature/Cargo.toml"),
            "[package]\nname='ignored'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(
            root.path().join(".branches/feature/src/lib.rs"),
            "pub fn ignored() {}\n",
        )
        .unwrap();
        let mut inventory_file = tempfile::NamedTempFile::new().unwrap();
        serde_json::to_writer(
            inventory_file.as_file_mut(),
            &json!({
                "contract_version": "depgraph-repository-file-inventory-v1",
                "paths": ["Cargo.toml", "src/lib.rs"]
            }),
        )
        .unwrap();
        inventory_file.as_file_mut().flush().unwrap();

        let result = scan_with_inventory_file(root.path(), inventory_file.path()).unwrap();
        let serialized =
            serde_json::to_string(&(result.nodes, result.edges, result.sites)).unwrap();
        assert!(!serialized.contains(".branches"));
        assert!(!serialized.contains("ignored"));
        assert!(result.files.iter().any(|file| file.path == "src/lib.rs"));
    }

    #[test]
    fn source_hash_uses_raw_utf8_bytes_and_explicit_algorithm_prefix() {
        assert_eq!(
            source_content_hash("abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn syntax_condition_implication_accepts_only_proven_narrower_uses() {
        let feature = Condition::Eq {
            key: "cfg.feature".into(),
            value: Value::String("a".into()),
        };
        let unix = Condition::Defined {
            key: "cfg.unix".into(),
        };
        let windows = Condition::Defined {
            key: "cfg.windows".into(),
        };
        let narrowed = Condition::All {
            conditions: vec![feature.clone(), unix.clone()],
        };
        assert!(condition_implies(&narrowed, &feature));
        assert!(condition_implies(&narrowed, &unix));
        assert!(!condition_implies(&feature, &narrowed));
        assert!(condition_implies(
            &unix,
            &Condition::Any {
                conditions: vec![unix.clone(), windows.clone()]
            }
        ));
        assert!(!condition_implies(
            &Condition::Any {
                conditions: vec![unix, windows]
            },
            &feature
        ));
    }

    fn write_complete_semantic_fixture(root: &Path) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='complete'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(
            root.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"complete\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub mod model;\n").unwrap();
        fs::write(root.join("src/model.rs"), "pub struct Thing;\n").unwrap();
    }

    fn forced_semantic_failure(
        _model: &SafeProjectModel,
        _contexts: &BTreeMap<String, SemanticCrateContext>,
        _occurrences_by_path: &OccurrenceIndex<'_>,
        _profile_id: &str,
    ) -> Result<SemanticDelta> {
        bail!("forced typed semantic backend failure")
    }

    fn invalid_semantic_delta(
        model: &SafeProjectModel,
        contexts: &BTreeMap<String, SemanticCrateContext>,
        occurrences_by_path: &OccurrenceIndex<'_>,
        profile_id: &str,
    ) -> Result<SemanticDelta> {
        let mut delta = extract_semantic_delta(model, contexts, occurrences_by_path, profile_id)?;
        let site = delta
            .sites
            .first_mut()
            .context("fixture must emit a semantic import site")?;
        site.evidence
            .first_mut()
            .context("semantic fixture site must have evidence")?
            .path = Some("__missing_semantic_input__.rs".into());
        Ok(delta)
    }

    fn write_syntax_only_fixture(root: &Path, source: &str) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            concat!(
                "[package]\n",
                "name='syntax-only'\n",
                "version='0.1.0'\n",
                "edition='2024'\n",
                "\n",
                "[dependencies]\n",
                "serde='1'\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("Cargo.lock"),
            concat!(
                "version = 4\n",
                "\n",
                "[[package]]\n",
                "name = \"serde\"\n",
                "version = \"1.0.0\"\n",
                "\n",
                "[[package]]\n",
                "name = \"syntax-only\"\n",
                "version = \"0.1.0\"\n",
                "dependencies = [\"serde\"]\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel='vendor-fork'\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), source).unwrap();
    }

    #[test]
    fn syntax_only_crate_paths_resolve_to_the_file_of_the_named_module() {
        // #564: without HIR, `use crate::a::Item` must be a file-level
        // dependency on the file that holds module `a`, not on the crate root
        // file that only declares `mod a;`.
        let temp = tempfile::tempdir().unwrap();
        write_syntax_only_fixture(
            temp.path(),
            r#"pub mod model;
pub mod nested;
pub mod inline {
    pub struct Inner;
}

pub struct Root;
pub enum Kind {
    A,
}

use crate::model::Thing;
use Kind::A;
"#,
        );
        fs::write(
            temp.path().join("src/model.rs"),
            "pub struct Thing;\nuse crate::Root;\nuse super::nested::deep::Leaf;\n",
        )
        .unwrap();
        fs::create_dir_all(temp.path().join("src/nested")).unwrap();
        fs::write(temp.path().join("src/nested/mod.rs"), "pub mod deep;\n").unwrap();
        fs::write(
            temp.path().join("src/nested/deep.rs"),
            "pub struct Leaf;\nuse crate::inline::Inner;\nuse self::Missing;\n",
        )
        .unwrap();

        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnly,
        )
        .unwrap();
        assert_eq!(result.profile.properties["rust_hir_mode"], "syntax-only");

        let file_id = |path: &str| {
            result
                .nodes
                .iter()
                .find(|node| node.kind == "file" && node.locator == format!("file:{path}"))
                .unwrap_or_else(|| panic!("missing file node {path}"))
                .id
                .clone()
        };
        let use_site = |source: &str, specifier: &str| {
            let source_id = file_id(source);
            result
                .sites
                .iter()
                .find(|site| {
                    site.kind == "rust_use"
                        && site.source == source_id
                        && site.specifier == specifier
                })
                .unwrap_or_else(|| panic!("missing use site {specifier} in {source}"))
        };
        for (source, specifier, target) in [
            ("src/lib.rs", "crate::model::Thing", "src/model.rs"),
            ("src/model.rs", "crate::Root", "src/lib.rs"),
            (
                "src/model.rs",
                "super::nested::deep::Leaf",
                "src/nested/deep.rs",
            ),
            ("src/nested/deep.rs", "crate::inline::Inner", "src/lib.rs"),
        ] {
            let site = use_site(source, specifier);
            assert_eq!(
                site.resolution_status,
                ResolutionStatus::Resolved,
                "{source}: {specifier}"
            );
            assert_eq!(
                site.target_ids,
                vec![file_id(target)],
                "{source}: {specifier}"
            );
            assert!(
                result.edges.iter().any(|edge| {
                    edge.site_id.as_deref() == Some(site.id.as_str())
                        && edge.kind == "imports"
                        && edge.target == file_id(target)
                }),
                "{source}: {specifier}"
            );
        }
        // A path that is not rooted at `crate`, `self`, or `super` never falls
        // back to the crate root file: `Kind` is an enum, not a module.
        assert_eq!(
            use_site("src/lib.rs", "Kind::A").resolution_status,
            ResolutionStatus::Unresolved
        );
        // A path into the importing file itself keeps its module-level target
        // instead of becoming a file self-loop.
        let self_path = use_site("src/nested/deep.rs", "self::Missing");
        assert_eq!(self_path.target_ids.len(), 1);
        assert!(result.nodes.iter().any(|node| {
            node.id == self_path.target_ids[0]
                && node.kind == "module"
                && node.display_name.as_deref() == Some("nested::deep")
        }));
    }

    #[test]
    fn syntax_crate_paths_follow_reexport_chains_to_the_defining_file() {
        // #622: `use crate::Config` must reach the file that defines `Config`
        // through `pub use config::Config` in the crate root, and stay at the
        // module when the chain cannot be decided.
        let temp = tempfile::tempdir().unwrap();
        write_syntax_only_fixture(
            temp.path(),
            r#"pub mod ambiguous_a;
pub mod ambiguous_b;
pub mod config;
pub mod consumer;
pub mod cycle;
pub mod globbed;
pub mod layers;
pub mod leaf;
pub mod plat_unix;
pub mod plat_windows;
pub mod renamed;

pub use config::{Config, load_config};
pub use layers::Deep;
pub use renamed::Original as Alias;
pub use globbed::*;
pub use ambiguous_a::*;
pub use ambiguous_b::*;
pub use cycle::Looped;
#[cfg(unix)]
pub use plat_unix::Plat;
#[cfg(windows)]
pub use plat_windows::Plat;
pub use serde::Serialize;

pub struct Local;
"#,
        );
        let files = [
            (
                "src/config.rs",
                "pub struct Config;\npub fn load_config() {}\n",
            ),
            ("src/leaf.rs", "pub struct Deep;\n"),
            (
                "src/layers/mod.rs",
                "pub mod inner;\npub use self::inner::Deep;\n",
            ),
            (
                "src/layers/inner.rs",
                "pub(crate) use super::super::leaf::Deep;\n",
            ),
            ("src/renamed.rs", "pub struct Original;\n"),
            (
                "src/globbed.rs",
                "pub struct FromGlob;\npub struct Local;\nfn hidden() {}\n",
            ),
            ("src/ambiguous_a.rs", "pub struct Twice;\n"),
            ("src/ambiguous_b.rs", "pub struct Twice;\n"),
            ("src/cycle.rs", "pub use crate::Looped;\n"),
            ("src/plat_unix.rs", "pub struct Plat;\n"),
            ("src/plat_windows.rs", "pub struct Plat;\n"),
            (
                "src/consumer.rs",
                concat!(
                    "use crate::Config;\n",
                    "use crate::load_config;\n",
                    "use crate::Deep;\n",
                    "use crate::layers::Deep as LayerDeep;\n",
                    "use crate::Alias;\n",
                    "use crate::FromGlob;\n",
                    "use crate::Twice;\n",
                    "use crate::Local;\n",
                    "use crate::hidden;\n",
                    "use crate::Looped;\n",
                    "use crate::Plat;\n",
                    "use crate::Serialize;\n",
                    "use crate::config::Config as Direct;\n",
                ),
            ),
        ];
        for (path, source) in files {
            let path = temp.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, source).unwrap();
        }

        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnly,
        )
        .unwrap();
        let file_id = |path: &str| {
            result
                .nodes
                .iter()
                .find(|node| node.kind == "file" && node.locator == format!("file:{path}"))
                .unwrap_or_else(|| panic!("missing file node {path}"))
                .id
                .clone()
        };
        let consumer = file_id("src/consumer.rs");
        let use_site = |specifier: &str| {
            result
                .sites
                .iter()
                .find(|site| {
                    site.kind == "rust_use"
                        && site.source == consumer
                        && site.specifier == specifier
                })
                .unwrap_or_else(|| panic!("missing use site {specifier}"))
        };
        let chain_of = |site: &DependencySite| {
            site.evidence[0]
                .properties
                .get("reexport_chain")
                .map(|chain| {
                    chain
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|hop| {
                            format!(
                                "{}:{}:{}",
                                hop["path"].as_str().unwrap(),
                                hop["line"],
                                hop["target_specifier"].as_str().unwrap()
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        for (specifier, target, chain) in [
            // One re-export, of a type and of a function.
            (
                "crate::Config",
                "src/config.rs",
                vec!["src/lib.rs:13:config::Config"],
            ),
            (
                "crate::load_config",
                "src/config.rs",
                vec!["src/lib.rs:13:config::load_config"],
            ),
            // Several re-exports in a row, through `self::` and `super::`.
            (
                "crate::Deep",
                "src/leaf.rs",
                vec![
                    "src/lib.rs:14:layers::Deep",
                    "src/layers/mod.rs:2:self::inner::Deep",
                    "src/layers/inner.rs:1:super::super::leaf::Deep",
                ],
            ),
            (
                "crate::layers::Deep as LayerDeep",
                "src/leaf.rs",
                vec![
                    "src/layers/mod.rs:2:self::inner::Deep",
                    "src/layers/inner.rs:1:super::super::leaf::Deep",
                ],
            ),
            // `as` binds the alias, and the target module holds the original.
            (
                "crate::Alias",
                "src/renamed.rs",
                vec!["src/lib.rs:15:renamed::Original"],
            ),
            // Exactly one glob provides the name.
            (
                "crate::FromGlob",
                "src/globbed.rs",
                vec!["src/lib.rs:16:globbed::*"],
            ),
            // The module is already the definition: no chain.
            ("crate::config::Config as Direct", "src/config.rs", vec![]),
            // Two globs provide the name: stay at the module.
            ("crate::Twice", "src/lib.rs", vec![]),
            // A local item shadows the glob that also provides the name.
            ("crate::Local", "src/lib.rs", vec![]),
            // A glob does not see a private item.
            ("crate::hidden", "src/lib.rs", vec![]),
            // A cycle of re-exports is stopped and keeps the module.
            ("crate::Looped", "src/lib.rs", vec![]),
            // Two cfg alternatives re-export the name from different files.
            ("crate::Plat", "src/lib.rs", vec![]),
            // A re-export from another crate is not followed.
            ("crate::Serialize", "src/lib.rs", vec![]),
        ] {
            let site = use_site(specifier);
            assert_eq!(
                site.resolution_status,
                ResolutionStatus::Resolved,
                "{specifier}"
            );
            assert_eq!(site.target_ids, vec![file_id(target)], "{specifier}");
            assert_eq!(chain_of(site), chain, "{specifier}");
            let edges: Vec<_> = result
                .edges
                .iter()
                .filter(|edge| edge.site_id.as_deref() == Some(site.id.as_str()))
                .collect();
            assert_eq!(edges.len(), 1, "{specifier}");
            assert_eq!(edges[0].kind, "imports", "{specifier}");
            assert_eq!(edges[0].target, file_id(target), "{specifier}");
            // The binding facts stay those of the `use` leaf itself.
            let evidence = &site.evidence[0].properties;
            assert_eq!(
                evidence["target_specifier"],
                json!(specifier.split(" as ").next().unwrap()),
                "{specifier}"
            );
            assert_eq!(evidence["reexport"], json!(false), "{specifier}");
        }

        // The re-export sites of the crate root follow the rest of the chain.
        let lib = file_id("src/lib.rs");
        let reexport = result
            .sites
            .iter()
            .find(|site| {
                site.kind == "rust_reexport"
                    && site.source == lib
                    && site.specifier == "layers::Deep"
            })
            .expect("re-export site");
        assert_eq!(reexport.target_ids, vec![file_id("src/leaf.rs")]);
        assert!(result.edges.iter().any(|edge| {
            edge.site_id.as_deref() == Some(reexport.id.as_str())
                && edge.kind == "reexports"
                && edge.target == file_id("src/leaf.rs")
        }));
    }

    #[test]
    fn syntax_reexport_chains_stop_at_the_depth_limit() {
        // A chain of `MAX_REEXPORT_CHAIN_DEPTH` re-exports is followed; one
        // more keeps the module instead of following an unbounded chain.
        for (reexports, expected) in [
            (
                MAX_REEXPORT_CHAIN_DEPTH,
                format!("src/m{}.rs", MAX_REEXPORT_CHAIN_DEPTH - 1),
            ),
            (MAX_REEXPORT_CHAIN_DEPTH + 1, "src/lib.rs".to_owned()),
        ] {
            // The crate root re-exports from m0, each m<i> from m<i+1>, and
            // the last module defines the item.
            let last = reexports - 1;
            let temp = tempfile::tempdir().unwrap();
            let mut lib = String::new();
            for index in 0..=last {
                lib.push_str(&format!("pub mod m{index};\n"));
            }
            lib.push_str("pub mod consumer;\npub use m0::Item;\n");
            write_syntax_only_fixture(temp.path(), &lib);
            for index in 0..last {
                fs::write(
                    temp.path().join(format!("src/m{index}.rs")),
                    format!("pub use crate::m{}::Item;\n", index + 1),
                )
                .unwrap();
            }
            fs::write(
                temp.path().join(format!("src/m{last}.rs")),
                "pub struct Item;\n",
            )
            .unwrap();
            fs::write(temp.path().join("src/consumer.rs"), "use crate::Item;\n").unwrap();
            let result = scan_with_inventory_and_semantic_extractor(
                temp.path(),
                None,
                semantic_extractor_must_not_run,
                HirMode::SyntaxOnly,
            )
            .unwrap();
            let file_id = |path: &str| {
                result
                    .nodes
                    .iter()
                    .find(|node| node.kind == "file" && node.locator == format!("file:{path}"))
                    .unwrap_or_else(|| panic!("missing file node {path}"))
                    .id
                    .clone()
            };
            let consumer = file_id("src/consumer.rs");
            let site = result
                .sites
                .iter()
                .find(|site| site.kind == "rust_use" && site.source == consumer)
                .expect("use site");
            assert_eq!(
                site.target_ids,
                vec![file_id(&expected)],
                "{reexports} re-exports"
            );
        }
    }

    #[test]
    fn syntax_reexport_chains_keep_the_module_when_a_binding_may_be_hidden() {
        // #622 review: a glob is followed only when no binding that the index
        // cannot see (a macro-generated item, an external glob, a private
        // glob) may provide the same name.
        let temp = tempfile::tempdir().unwrap();
        write_syntax_only_fixture(
            temp.path(),
            r#"pub mod config;
pub mod consumer;
pub mod external;
pub mod generated;
pub mod mixed;
pub mod unnamed;

pub use config::Config;

pub mod inline_consumer {
    use crate::Config;
}
"#,
        );
        let files = [
            ("src/config.rs", "pub struct Config;\n"),
            (
                "src/generated/mod.rs",
                "pub mod inner;\npub use self::inner::*;\nmake_items!();\n",
            ),
            ("src/generated/inner.rs", "pub struct Shadowed;\n"),
            (
                "src/external/mod.rs",
                "pub mod local;\npub use self::local::*;\npub use std::fmt::*;\n",
            ),
            ("src/external/local.rs", "pub struct Debug;\n"),
            (
                "src/mixed/mod.rs",
                "mod functions;\nmod types;\nuse self::types::*;\npub use self::functions::*;\n",
            ),
            ("src/mixed/types.rs", "pub struct Both {}\n"),
            ("src/mixed/functions.rs", "pub fn Both() {}\n"),
            (
                "src/unnamed/mod.rs",
                "pub mod a;\npub mod b;\npub use self::a as _;\npub use self::b::*;\n",
            ),
            ("src/unnamed/a.rs", "pub struct Only;\n"),
            ("src/unnamed/b.rs", "pub struct Only;\n"),
            (
                "src/consumer.rs",
                concat!(
                    "use crate::generated::Shadowed;\n",
                    "use crate::external::Debug;\n",
                    "use crate::mixed::Both;\n",
                    "use crate::unnamed::Only;\n",
                ),
            ),
        ];
        for (path, source) in files {
            let path = temp.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, source).unwrap();
        }
        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnly,
        )
        .unwrap();
        let file_id = |path: &str| {
            result
                .nodes
                .iter()
                .find(|node| node.kind == "file" && node.locator == format!("file:{path}"))
                .unwrap_or_else(|| panic!("missing file node {path}"))
                .id
                .clone()
        };
        let target_of = |source: &str, specifier: &str| {
            let source = file_id(source);
            result
                .sites
                .iter()
                .find(|site| {
                    site.kind == "rust_use" && site.source == source && site.specifier == specifier
                })
                .unwrap_or_else(|| panic!("missing use site {specifier}"))
                .target_ids
                .clone()
        };
        for (source, specifier, target) in [
            // A macro invocation may define an item that shadows the glob.
            (
                "src/consumer.rs",
                "crate::generated::Shadowed",
                "src/generated/mod.rs",
            ),
            // An external glob may provide the name in another namespace.
            (
                "src/consumer.rs",
                "crate::external::Debug",
                "src/external/mod.rs",
            ),
            // A private glob may provide the name in another namespace.
            ("src/consumer.rs", "crate::mixed::Both", "src/mixed/mod.rs"),
            // `use path as _` binds no name and is not a glob.
            (
                "src/consumer.rs",
                "crate::unnamed::Only",
                "src/unnamed/b.rs",
            ),
            // A module inline in the importing file still follows the root's
            // re-exports out of that file.
            ("src/lib.rs", "crate::Config", "src/config.rs"),
        ] {
            assert_eq!(
                target_of(source, specifier),
                vec![file_id(target)],
                "{specifier}"
            );
        }
    }

    #[test]
    fn syntax_reexport_glob_probes_stay_within_the_lookup_budget() {
        // Every module of each level glob-imports every module of the next
        // level. Probing an absent name would visit 6^6 modules without the
        // budget; with it the lookup stops and keeps the crate root.
        const LEVELS: usize = 6;
        const WIDTH: usize = 6;
        let temp = tempfile::tempdir().unwrap();
        let mut lib = String::from("pub mod consumer;\n");
        for level in 0..LEVELS {
            for index in 0..WIDTH {
                lib.push_str(&format!("pub mod l{level}_{index};\n"));
            }
        }
        for index in 0..WIDTH {
            lib.push_str(&format!("pub use l0_{index}::*;\n"));
        }
        write_syntax_only_fixture(temp.path(), &lib);
        for level in 0..LEVELS {
            for index in 0..WIDTH {
                let mut source = String::new();
                if level + 1 < LEVELS {
                    for next in 0..WIDTH {
                        source.push_str(&format!("pub use crate::l{}_{next}::*;\n", level + 1));
                    }
                }
                fs::write(temp.path().join(format!("src/l{level}_{index}.rs")), source).unwrap();
            }
        }
        fs::write(temp.path().join("src/consumer.rs"), "use crate::Missing;\n").unwrap();
        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnly,
        )
        .unwrap();
        let file_id = |path: &str| {
            result
                .nodes
                .iter()
                .find(|node| node.kind == "file" && node.locator == format!("file:{path}"))
                .unwrap_or_else(|| panic!("missing file node {path}"))
                .id
                .clone()
        };
        let consumer = file_id("src/consumer.rs");
        let site = result
            .sites
            .iter()
            .find(|site| site.kind == "rust_use" && site.source == consumer)
            .expect("use site");
        assert_eq!(site.target_ids, vec![file_id("src/lib.rs")]);
    }

    #[test]
    fn syntax_fallback_resolves_prelude_manifest_import_and_local_module_types() {
        let temp = tempfile::tempdir().unwrap();
        write_syntax_only_fixture(
            temp.path(),
            r#"pub mod model;

use crate::model::Thing as ImportedThing;
use crate::model as m;
use std::path::Path as StdPath;

pub struct String;
#[cfg(feature = "a")]
pub struct FeatureThing;

pub struct Record {
    name: String,
    values: Vec<Option<Result<u8, MissingError>>>,
    path: StdPath,
    imported: ImportedThing,
    qualified: crate::model::Thing,
    qualified_alias: m::Thing,
    #[cfg(all(feature = "a", unix))]
    condition_narrower_than_definition: FeatureThing,
    external: serde::Serialize,
    unknown: MissingType,
}

pub fn scoped() {
    use crate::model::Thing as BlockThing;
    let _: BlockThing;
}
"#,
        );
        fs::write(temp.path().join("src/model.rs"), "pub struct Thing;\n").unwrap();

        let result = scan(temp.path()).unwrap();
        assert_eq!(
            result.profile.properties["rust_hir_toolchain_status"],
            "unsupported"
        );
        let type_site = |specifier: &str| {
            result
                .sites
                .iter()
                .find(|site| site.kind == "type_use" && site.specifier == specifier)
                .unwrap_or_else(|| panic!("missing type-use site {specifier}"))
        };

        for specifier in [
            "String",
            "Vec",
            "Option",
            "Result",
            "StdPath",
            "ImportedThing",
            "crate::model::Thing",
            "m::Thing",
            "FeatureThing",
            "serde::Serialize",
        ] {
            let site = type_site(specifier);
            assert_ne!(
                site.resolution_status,
                ResolutionStatus::Unresolved,
                "{specifier}"
            );
            assert_eq!(site.precision, Precision::Heuristic, "{specifier}");
        }
        assert_eq!(
            type_site("MissingError").resolution_status,
            ResolutionStatus::Unresolved
        );
        assert_eq!(
            type_site("MissingType").resolution_status,
            ResolutionStatus::Unresolved
        );
        assert_eq!(
            type_site("BlockThing").resolution_status,
            ResolutionStatus::Unresolved,
            "a block-local import must not leak into the file/module scope index"
        );
        let shadowed_prelude = type_site("String");
        assert_eq!(
            shadowed_prelude.resolution_status,
            ResolutionStatus::Resolved
        );
        assert!(shadowed_prelude.target_ids.iter().all(|target_id| {
            result.nodes.iter().any(|node| {
                node.id == *target_id
                    && node.kind == "type"
                    && node.properties["resolution_provenance"] == "static-syntax"
            })
        }));

        let summary = &result.profile.properties["rust_syntax_fallback_summary"];
        assert_eq!(summary["contract"], "rust-syntax-fallback-summary-v1");
        assert!(
            summary["resolution_class_counts"]["syntax_proven"]
                .as_u64()
                .unwrap()
                >= 8
        );
        assert!(
            summary["resolution_class_counts"]["hir_required"]
                .as_u64()
                .unwrap()
                >= 3
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "RUST_SYNTAX_FALLBACK_SUMMARY")
            .expect("human/JSON fallback summary diagnostic");
        assert!(diagnostic.message.contains("require HIR"));
        assert_eq!(
            diagnostic.properties["contract"],
            "rust-syntax-fallback-summary-v1"
        );
        assert_eq!(
            serde_json::to_value(&diagnostic.properties).unwrap(),
            *summary
        );
        assert!(!result.coverage.project_code_executed);
    }

    #[test]
    fn syntax_fallback_respects_no_std_no_implicit_prelude_and_edition_vocabularies() {
        let std_policy = RustPreludePolicy::default();
        let core_policy = RustPreludePolicy {
            implicit: true,
            std: false,
        };
        assert!(rust_prelude_type("String", "2024", std_policy));
        assert!(!rust_prelude_type("String", "2024", core_policy));
        assert!(rust_prelude_type("Option", "2015", core_policy));
        assert!(!rust_prelude_type("Debug", "2024", std_policy));
        assert!(!rust_prelude_type("TryFrom", "2018", std_policy));
        assert!(rust_prelude_type("TryFrom", "2021", std_policy));
        assert!(!rust_prelude_type("Future", "2021", std_policy));
        assert!(rust_prelude_type("Future", "2024", std_policy));

        let no_std = tempfile::tempdir().unwrap();
        write_syntax_only_fixture(
            no_std.path(),
            "#![no_std]\npub struct Record { pub values: Vec<u8>, pub option: Option<u8> }\n",
        );
        let result = scan(no_std.path()).unwrap();
        let type_status = |specifier: &str| {
            result
                .sites
                .iter()
                .find(|site| site.kind == "type_use" && site.specifier == specifier)
                .map(|site| site.resolution_status)
                .unwrap_or_else(|| panic!("missing type-use site {specifier}"))
        };
        assert_eq!(type_status("Vec"), ResolutionStatus::Unresolved);
        assert_eq!(type_status("Option"), ResolutionStatus::External);

        let no_implicit = tempfile::tempdir().unwrap();
        write_syntax_only_fixture(
            no_implicit.path(),
            "#![no_implicit_prelude]\npub struct Record { pub text: String, pub option: Option<u8> }\n",
        );
        let result = scan(no_implicit.path()).unwrap();
        for specifier in ["String", "Option"] {
            assert_eq!(
                result
                    .sites
                    .iter()
                    .find(|site| site.kind == "type_use" && site.specifier == specifier)
                    .map(|site| site.resolution_status),
                Some(ResolutionStatus::Unresolved),
                "{specifier}"
            );
        }
    }

    #[test]
    fn occurrence_diagnostics_are_bounded_and_keep_every_site_and_span() {
        use std::fmt::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let mut source = String::new();
        for index in 0..32 {
            writeln!(source, "unknown_macro!({index});").unwrap();
            writeln!(source, "#[derive(CustomDerive)]").unwrap();
            writeln!(source, "pub struct Derived{index};").unwrap();
            writeln!(source, "#[repr(align(env!(\"ALIGN_{index}\")))]").unwrap();
            writeln!(source, "pub struct Unsupported{index}(u8);").unwrap();
        }
        write_syntax_only_fixture(temp.path(), &source);

        let first = scan(temp.path()).unwrap();
        let second = scan(temp.path()).unwrap();
        let occurrence_codes = [
            "MACRO_EXPANSION_NOT_EVALUATED",
            "PROC_MACRO_EXPANSION_NOT_EXECUTED",
            "RUST_ATTRIBUTE_UNSUPPORTED",
        ];
        for code in occurrence_codes {
            let matching = first
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == code)
                .collect::<Vec<_>>();
            assert_eq!(matching.len(), 1, "{code} must be cause-aggregated");
            let diagnostic = matching[0];
            let diagnostic_group = diagnostic.properties["diagnostic_group"]
                .as_str()
                .expect("diagnostic group");
            let occurrence_count = diagnostic.properties["occurrence_count"]
                .as_u64()
                .expect("occurrence count");
            let affected_sites = first
                .sites
                .iter()
                .filter(|site| {
                    site.evidence.iter().any(|evidence| {
                        evidence
                            .properties
                            .get("fallback_diagnostic_group")
                            .and_then(Value::as_str)
                            == Some(diagnostic_group)
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(affected_sites.len() as u64, occurrence_count);
            assert_eq!(
                diagnostic.properties["affected_site_count"],
                occurrence_count
            );
            assert_eq!(
                diagnostic.properties["affected_site_ids_digest"],
                ordered_string_digest(affected_sites.iter().map(|site| site.id.as_str()))
            );
            assert!(occurrence_count >= 32, "{code}");
            assert!(diagnostic.evidence.len() <= 5);
            assert!(
                serde_json::to_vec(diagnostic).unwrap().len() < 64 * 1024,
                "aggregate diagnostic must stay bounded"
            );
            assert!(
                diagnostic.properties["omitted_evidence_count"]
                    .as_u64()
                    .unwrap()
                    >= occurrence_count.saturating_sub(5)
            );
            for site in affected_sites {
                assert_eq!(site.resolution_status, ResolutionStatus::Unresolved);
                assert!(site.evidence.iter().all(|evidence| {
                    evidence.path.as_deref() == Some("src/lib.rs")
                        && evidence.start_line.is_some()
                        && evidence.start_column.is_some()
                        && evidence.end_line.is_some()
                        && evidence.end_column.is_some()
                }));
            }
        }
        assert!(!first.coverage.project_code_executed);
        assert_eq!(
            serde_json::to_value((
                &first.profile,
                &first.nodes,
                &first.edges,
                &first.sites,
                &first.diagnostics,
                &first.coverage,
            ))
            .unwrap(),
            serde_json::to_value((
                &second.profile,
                &second.nodes,
                &second.edges,
                &second.sites,
                &second.diagnostics,
                &second.coverage,
            ))
            .unwrap(),
            "fallback graph and summaries must be deterministic"
        );
    }

    #[test]
    fn realistic_syntax_only_fixture_keeps_useful_resolution_and_bounded_diagnostics() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/syntax-fallback-realistic");

        let result = scan(&fixture).unwrap();
        let type_sites = result
            .sites
            .iter()
            .filter(|site| site.kind == "type_use")
            .collect::<Vec<_>>();
        let type_count = type_sites.len();
        let type_unresolved = type_sites
            .iter()
            .filter(|site| site.resolution_status == ResolutionStatus::Unresolved)
            .count();
        let type_resolved = type_sites
            .iter()
            .filter(|site| site.resolution_status == ResolutionStatus::Resolved)
            .count();
        let type_external = type_sites
            .iter()
            .filter(|site| site.resolution_status == ResolutionStatus::External)
            .count();
        let macro_sites = result
            .sites
            .iter()
            .filter(|site| {
                matches!(
                    site.kind.as_str(),
                    "macro_expansion" | "proc_macro_expansion" | "unsupported_attribute"
                )
            })
            .count();

        assert_eq!(result.coverage.files_discovered, 9);
        assert!(type_count >= 80);
        assert!(type_resolved >= 30);
        assert!(type_external >= 35);
        assert!(
            type_unresolved * 10 < type_count,
            "ordinary type-use unresolved rate must stay below 10%: {type_unresolved}/{type_count}"
        );
        assert!(macro_sites >= 50);
        for code in [
            "MACRO_EXPANSION_NOT_EVALUATED",
            "PROC_MACRO_EXPANSION_NOT_EXECUTED",
        ] {
            let diagnostics = result
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == code)
                .collect::<Vec<_>>();
            assert_eq!(diagnostics.len(), 1, "{code}");
            assert!(diagnostics[0].evidence.len() <= 5);
            assert!(
                diagnostics[0].properties["occurrence_count"]
                    .as_u64()
                    .unwrap()
                    >= 4
            );
        }
        assert!(result.diagnostics.len() < 12);
        assert!(!result.coverage.project_code_executed);
        assert!(
            result
                .sites
                .iter()
                .filter(|site| site.resolution_status == ResolutionStatus::Unresolved)
                .all(|site| site.evidence.iter().all(|evidence| {
                    evidence.path.is_some()
                        && evidence.start_line.is_some()
                        && evidence.start_column.is_some()
                        && evidence.end_line.is_some()
                        && evidence.end_column.is_some()
                }))
        );
    }

    #[test]
    fn development_hir_profile_requires_an_attested_sysroot_for_semantic_complete() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());

        let result = scan(temp.path()).unwrap();

        assert_eq!(result.coverage.files_skipped, 0);
        assert_eq!(result.coverage.unsupported_syntax, 0);
        assert_eq!(result.coverage.unresolved, 0);
        assert!(
            result
                .coverage
                .completeness
                .contains(&CompletenessLevel::SyntaxComplete)
        );
        assert!(
            !result
                .coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete)
        );
        if result.profile.properties["rust_hir_toolchain_status"] != "compatible" {
            assert_eq!(
                result.profile.properties["rust_hir_enable_gate"],
                "toolchain-unsupported"
            );
            assert_eq!(
                result.profile.properties["rust_hir_sysroot_status"],
                "not-invoked"
            );
            assert!(
                result
                    .coverage
                    .reasons
                    .iter()
                    .any(|reason| reason == "rust-hir-unsupported")
            );
            crate::emit::build_events("semantic-complete-contract", result).unwrap();
            return;
        }
        assert_eq!(
            result.profile.properties["rust_hir_enable_gate"],
            "release-gate-pending"
        );
        assert_eq!(
            result.profile.properties["rust_hir_sysroot_status"],
            "unavailable"
        );
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "rust-hir-sysroot-unavailable")
        );
        crate::emit::build_events("semantic-complete-contract", result).unwrap();
    }

    #[test]
    fn nested_cfg_attr_conditions_are_preserved_without_sysroot_promotion() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());
        fs::write(
            temp.path().join("src/lib.rs"),
            r#"pub struct Local;

#[cfg_attr(feature = "p", cfg_attr(feature = "q", cfg(unix)))]
pub fn consume(_: Local) {}
"#,
        )
        .unwrap();

        let result = scan(temp.path()).unwrap();

        assert!(
            !result
                .coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete)
        );
        let condition = result
            .sites
            .iter()
            .filter(|site| site.kind == "type_use")
            .map(|site| site.condition.render())
            .find(|condition| condition.contains("\"p\"") && condition.contains("\"q\""))
            .expect("nested cfg_attr type-use condition");
        assert!(condition.contains("rust.cfg.unix"));
        assert!(condition.matches('!').count() >= 2);
    }

    /// Returns the `hir_required` remediation from both the profile summary
    /// and the RUST_SYNTAX_FALLBACK_SUMMARY diagnostic, asserting they agree.
    fn hir_required_remediation(result: &ScanResult) -> String {
        let profile_value = result.profile.properties["rust_syntax_fallback_summary"]
            ["remediation"]["hir_required"]
            .as_str()
            .expect("profile hir_required remediation")
            .to_owned();
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "RUST_SYNTAX_FALLBACK_SUMMARY")
            .expect("syntax fallback summary diagnostic");
        assert_eq!(
            diagnostic.properties["remediation"]["hir_required"],
            profile_value.as_str()
        );
        profile_value
    }

    /// Asserts the memory budget advice comes first, followed by the
    /// declaration-specific toolchain advice recorded in the profile.
    fn assert_memory_then_toolchain_remediation(result: &ScanResult) {
        let remediation = hir_required_remediation(result);
        let toolchain = result.profile.properties["rust_hir_toolchain_remediation"]
            .as_str()
            .expect("profile toolchain remediation");
        assert!(
            remediation.starts_with(MEMORY_BUDGET_REMEDIATION),
            "memory remediation must come first: {remediation}"
        );
        assert!(
            remediation.ends_with(toolchain),
            "toolchain remediation must follow the memory advice: {remediation}"
        );
    }

    fn semantic_extractor_must_not_run(
        _model: &SafeProjectModel,
        _contexts: &BTreeMap<String, SemanticCrateContext>,
        _occurrences_by_path: &OccurrenceIndex<'_>,
        _profile_id: &str,
    ) -> Result<SemanticDelta> {
        panic!("syntax-only mode must not invoke the HIR semantic extractor")
    }

    #[test]
    fn syntax_only_mode_skips_hir_and_records_memory_budget_degradation() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());

        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnly,
        )
        .unwrap();

        let properties = &result.profile.properties;
        assert_eq!(properties["rust_hir_mode"], "syntax-only");
        assert_eq!(properties["rust_hir_project_model"], "not-invoked");
        assert_eq!(properties["rust_hir_status"], "not-invoked");
        // Hosts without the baseline toolchain stop at the toolchain gate
        // first; the syntax-only marks must be recorded either way.
        let expected_gate = if properties["rust_hir_toolchain_status"] == "compatible" {
            "memory-budget-syntax-only"
        } else {
            "toolchain-unsupported"
        };
        assert_eq!(properties["rust_hir_enable_gate"], expected_gate);
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "rust-hir-memory-budget")
        );
        assert!(
            !result
                .coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete)
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "RUST_HIR_MEMORY_BUDGET_SYNTAX_ONLY")
            .expect("syntax-only diagnostic");
        assert_eq!(diagnostic.severity, DiagnosticSeverity::Warning);
        assert!(diagnostic.message.contains("max_worker_memory_bytes"));
        let remediation = hir_required_remediation(&result);
        if properties["rust_hir_toolchain_status"] == "compatible" {
            assert!(remediation.contains("max_worker_memory_bytes"));
            assert!(!remediation.contains("rustup"));
        } else {
            assert_memory_then_toolchain_remediation(&result);
        }
        assert!(result.nodes.iter().any(|node| node.kind == "module"));
        assert!(
            result
                .edges
                .iter()
                .all(|edge| edge.phase != Phase::Semantic)
        );
        let project_model = result
            .performance
            .iter()
            .find(|metric| metric.phase == "rust_hir_project_model")
            .expect("project model phase");
        assert_eq!(project_model.items, 0);
        assert!(
            result
                .performance
                .iter()
                .all(|metric| metric.phase != "rust_hir_semantic")
        );
    }

    #[test]
    fn syntax_only_mode_records_memory_budget_even_when_the_toolchain_gate_stops_hir() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());
        // A custom toolchain makes the toolchain gate fail regardless of the
        // host toolchain.
        fs::write(
            temp.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel='vendor-fork'\n",
        )
        .unwrap();

        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnly,
        )
        .unwrap();

        let properties = &result.profile.properties;
        assert_eq!(properties["rust_hir_toolchain_status"], "unsupported");
        assert_eq!(properties["rust_hir_mode"], "syntax-only");
        assert_eq!(properties["rust_hir_enable_gate"], "toolchain-unsupported");
        assert_eq!(properties["rust_hir_project_model"], "not-invoked");
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "rust-hir-memory-budget")
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == "RUST_HIR_MEMORY_BUDGET_SYNTAX_ONLY")
                .count(),
            1
        );
        // Fixing only one of the two causes does not restore HIR, so both
        // remediations are reported, memory budget first.
        assert_memory_then_toolchain_remediation(&result);
        assert!(
            properties["rust_hir_toolchain_remediation"]
                .as_str()
                .is_some_and(
                    |remediation| remediation.starts_with("declare a Rust release channel")
                )
        );
    }

    #[test]
    fn issue_797_syntax_only_mode_after_a_worker_exit_names_its_own_cause() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());

        let result = scan_with_inventory_and_semantic_extractor(
            temp.path(),
            None,
            semantic_extractor_must_not_run,
            HirMode::SyntaxOnlyAfterExit,
        )
        .unwrap();

        let properties = &result.profile.properties;
        assert_eq!(properties["rust_hir_mode"], "syntax-only");
        assert_eq!(properties["rust_hir_status"], "not-invoked");
        let reasons = &result.coverage.reasons;
        assert!(
            reasons
                .iter()
                .any(|reason| reason == "rust-hir-worker-exit")
        );
        assert!(
            reasons
                .iter()
                .all(|reason| reason != "rust-hir-memory-budget")
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "RUST_HIR_WORKER_EXIT_SYNTAX_ONLY")
            .expect("syntax-only diagnostic");
        assert_eq!(diagnostic.severity, DiagnosticSeverity::Warning);
        for text in [&diagnostic.message, &hir_required_remediation(&result)] {
            assert!(text.contains("report the crash"), "{text}");
            assert!(!text.contains("max_worker_memory_bytes"), "{text}");
        }
        assert!(result.nodes.iter().any(|node| node.kind == "module"));
    }

    #[test]
    fn full_mode_does_not_report_a_syntax_only_degradation() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());

        let result = scan(temp.path()).unwrap();

        assert!(!result.profile.properties.contains_key("rust_hir_mode"));
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .all(|reason| reason != "rust-hir-memory-budget")
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code != "RUST_HIR_MEMORY_BUDGET_SYNTAX_ONLY")
        );
        let remediation = hir_required_remediation(&result);
        assert_eq!(remediation, TOOLCHAIN_REMEDIATION);
        assert!(!remediation.contains("max_worker_memory_bytes"));
    }

    #[test]
    fn typed_hir_failure_preserves_syntax_and_discards_semantic_output() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());

        let result = scan_with_semantic_extractor(temp.path(), forced_semantic_failure).unwrap();

        assert_eq!(result.profile.properties["rust_hir_status"], "failed");
        assert_eq!(
            result.profile.properties["rust_hir_enable_gate"],
            "semantic-backend-failure"
        );
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "rust-hir-backend-failure")
        );
        assert!(
            !result
                .coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete)
        );
        assert!(result.nodes.iter().any(|node| node.kind == "module"));
        assert!(
            result
                .nodes
                .iter()
                .all(|node| !matches!(node.kind.as_str(), "symbol" | "type"))
        );
        assert!(
            result
                .edges
                .iter()
                .all(|edge| edge.phase != Phase::Semantic)
        );
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "RUST_HIR_BACKEND_FAILURE"
                && !diagnostic
                    .message
                    .contains(temp.path().to_string_lossy().as_ref())
        }));
    }

    #[test]
    fn late_semantic_validation_failure_is_atomic() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());

        let result = scan_with_semantic_extractor(temp.path(), invalid_semantic_delta).unwrap();

        assert_eq!(result.profile.properties["rust_hir_status"], "failed");
        assert!(
            result
                .nodes
                .iter()
                .all(|node| !matches!(node.kind.as_str(), "symbol" | "type"))
        );
        assert!(result.sites.iter().all(|site| {
            site.evidence
                .iter()
                .all(|evidence| evidence.kind != EvidenceKind::Semantic)
        }));
        assert!(
            result
                .edges
                .iter()
                .all(|edge| edge.phase != Phase::Semantic)
        );
        assert!(
            result
                .files
                .iter()
                .all(|file| file.discovered_sites == file.emitted_sites)
        );
    }

    #[test]
    fn scan_result_satisfies_site_edge_invariants() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/workspace");
        let result = scan(&fixture).unwrap();
        depgraph_protocol::validate_semantic_graph(&result.nodes, &result.edges, &result.sites)
            .unwrap();
        assert!(result.sites.iter().all(|site| !site.evidence.is_empty()));
        assert!(result.edges.iter().any(|edge| edge.phase == Phase::Source));
        assert!(
            result
                .edges
                .iter()
                .any(|edge| edge.phase == Phase::Semantic)
        );
    }

    #[test]
    fn broken_source_is_not_reported_as_syntax_complete() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("src")).unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname='broken'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("src/lib.rs"), "fn broken( {").unwrap();
        let result = scan(temp.path()).unwrap();
        assert_eq!(result.coverage.files_skipped, 1);
        assert!(result.coverage.unsupported_syntax > 0);
        assert!(result.coverage.completeness.is_empty());
    }

    #[test]
    fn invalid_nested_attribute_payload_is_not_reported_as_semantic_complete() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());
        fs::write(
            temp.path().join("src/lib.rs"),
            "#[repr(align(env!(\"OUT_DIR\")))]\npub struct Broken(u8);\n",
        )
        .unwrap();

        let result = scan(temp.path()).unwrap();

        assert!(result.coverage.unsupported_syntax > 0);
        assert!(
            !result
                .coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete)
        );
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "unsupported-attribute")
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "RUST_ATTRIBUTE_UNSUPPORTED")
        );
    }

    #[test]
    fn unverified_builtin_attribute_forms_are_not_reported_as_semantic_complete() {
        for source in [
            "#[repr = \"C\"]\npub struct Broken(u8);\n",
            "#[inline(foo)]\npub fn broken() {}\n",
            "#[repr(C, Rust)]\npub struct Broken(u8);\n",
            "#[cfg(not(unix, windows))]\npub fn broken() {}\n",
            "#[cfg(foo::bar)]\npub fn broken() {}\n",
            "#[cfg(foo::bar = \"x\")]\npub fn broken() {}\n",
            "#[cfg_attr(foo::bar, cfg(unix))]\npub fn broken() {}\n",
            "#[cfg_attr(unix, cfg(not(a, b)))]\npub fn broken() {}\n",
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_complete_semantic_fixture(temp.path());
            fs::write(temp.path().join("src/lib.rs"), source).unwrap();

            let result = scan(temp.path()).unwrap();

            assert!(result.coverage.unsupported_syntax > 0, "source: {source}");
            assert!(
                !result
                    .coverage
                    .completeness
                    .contains(&CompletenessLevel::SemanticComplete),
                "source: {source}"
            );
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| { diagnostic.code == "RUST_ATTRIBUTE_UNSUPPORTED" })
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_manifest_is_ledgered_without_reading_an_external_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            outside.join("Cargo.toml"),
            "[package]\nname='outside-secret'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub struct Local;\n").unwrap();
        symlink(outside.join("Cargo.toml"), root.join("Cargo.toml")).unwrap();

        let result = scan(&root).unwrap();
        assert!(result.coverage.files_skipped >= 1);
        assert!(result.coverage.unsupported_syntax >= 1);
        assert!(result.files.iter().any(|file| {
            file.path == "__depgraph_skipped__/Cargo.toml"
                && file.skipped
                && file.discovered_sites == 1
                && file.emitted_sites == 0
        }));
        assert!(result.coverage.completeness.is_empty());
        let serialized = serde_json::to_string(&(&result.nodes, &result.diagnostics)).unwrap();
        assert!(!serialized.contains("outside-secret"));
    }

    #[cfg(unix)]
    #[test]
    fn source_is_not_read_through_a_directory_replaced_after_an_earlier_read() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        for name in ["first.rs", "second.rs"] {
            fs::write(root.join("src").join(name), "pub struct Local;\n").unwrap();
            fs::write(outside.join(name), "pub struct Outside;\n").unwrap();
        }
        let first = root.join("src/first.rs");
        let second = root.join("src/second.rs");
        assert_eq!(
            read_text_within(&root, &first).unwrap(),
            "pub struct Local;\n"
        );

        fs::rename(root.join("src"), root.join("moved")).unwrap();
        symlink(&outside, root.join("src")).unwrap();
        for path in [&first, &second] {
            let error = read_text_within(&root, path).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("outside the canonical scan root")
            );
        }

        // A link that stays below the root is followed, as before.
        fs::remove_file(root.join("src")).unwrap();
        symlink(root.join("moved"), root.join("src")).unwrap();
        assert_eq!(
            read_text_within(&root, &second).unwrap(),
            "pub struct Local;\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_source_is_ledgered_without_reading_an_external_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside-secret.rs");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='local'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub struct Local;\n").unwrap();
        fs::write(
            &outside,
            "pub const OUTSIDE_SECRET: &str = \"do-not-read\";\n",
        )
        .unwrap();
        symlink(&outside, root.join("src/linked.rs")).unwrap();

        let result = scan(&root).unwrap();
        assert!(result.files.iter().any(|file| {
            file.path == "__depgraph_skipped__/src/linked.rs"
                && file.skipped
                && file.discovered_sites == 1
                && file.emitted_sites == 0
        }));
        assert!(result.coverage.completeness.is_empty());
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "RUST_SOURCE_PATH_CONFINEMENT"
                && diagnostic.path.as_deref() == Some("__depgraph_skipped__/src/linked.rs")
        }));
        let serialized = serde_json::to_string(&(&result.nodes, &result.diagnostics)).unwrap();
        assert!(!serialized.contains("OUTSIDE_SECRET"));
        assert!(!serialized.contains("do-not-read"));
    }

    #[test]
    fn malformed_lockfile_is_an_explicit_incomplete_ledger_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='local'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(root.join("Cargo.lock"), "this is not valid TOML = [\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub struct Local;\n").unwrap();

        let result = scan(&root).unwrap();
        assert!(result.files.iter().any(|file| {
            file.path == "Cargo.lock"
                && file.skipped
                && file.discovered_sites == 1
                && file.emitted_sites == 0
        }));
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "RUST_LOCKFILE_PARSE"
                && diagnostic.path.as_deref() == Some("Cargo.lock")
        }));
        assert!(result.coverage.unsupported_syntax >= 1);
        assert!(result.coverage.completeness.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn external_lockfile_symlink_is_not_followed_and_uses_a_confined_ledger_path() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside-secret.lock");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='local'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub struct Local;\n").unwrap();
        fs::write(
            &outside,
            "version = 4\n\n[[package]]\nname = 'outside-secret'\nversion = '9.9.9'\n",
        )
        .unwrap();
        symlink(&outside, root.join("Cargo.lock")).unwrap();

        let result = scan(&root).unwrap();
        assert!(result.files.iter().any(|file| {
            file.path == "__depgraph_skipped__/Cargo.lock"
                && file.skipped
                && file.discovered_sites == 1
                && file.emitted_sites == 0
        }));
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "RUST_LOCKFILE_PATH_CONFINEMENT"
                && diagnostic.path.as_deref() == Some("__depgraph_skipped__/Cargo.lock")
        }));
        assert!(result.coverage.completeness.is_empty());
        let serialized = serde_json::to_string(&(&result.nodes, &result.diagnostics)).unwrap();
        assert!(!serialized.contains("outside-secret"));
        assert!(!serialized.contains("9.9.9"));
    }

    #[test]
    fn non_baseline_declared_toolchain_is_reported_as_best_effort() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("src")).unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname='older'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("src/lib.rs"), "pub fn value() {}\n").unwrap();
        std::fs::write(
            temp.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel='1.80.0'\n",
        )
        .unwrap();
        let result = scan(temp.path()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "RUST_TOOLCHAIN_BEST_EFFORT")
        );
        assert_eq!(
            result.profile.properties["rust_toolchain_baseline"],
            RUST_TOOLCHAIN_BASELINE
        );
        assert_eq!(
            result.profile.properties["rust_hir_integration_policy"],
            RUST_HIR_INTEGRATION_POLICY
        );
        assert_eq!(result.profile.properties["project_code_executed"], false);
        assert_eq!(
            result.profile.properties["project_toolchain_executed"],
            false
        );
        assert!(
            result
                .coverage
                .reasons
                .contains(&"rust-toolchain-differs-from-baseline".to_owned())
        );
        assert_eq!(
            result.profile.properties["rust_toolchain_declaration_status"],
            "valid"
        );
        assert_eq!(
            result.profile.properties["rust_toolchain_probe_status"],
            result.profile.properties["rust_toolchain_observed"]["status"]
        );
    }

    #[test]
    fn custom_declared_toolchain_keeps_hir_disabled() {
        let temp = tempfile::tempdir().unwrap();
        write_complete_semantic_fixture(temp.path());
        fs::write(temp.path().join("rust-toolchain"), "vendor-fork\n").unwrap();

        let result = scan(temp.path()).unwrap();
        assert_eq!(
            result.profile.properties["rust_hir_toolchain_status"],
            "unsupported"
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "RUST_HIR_TOOLCHAIN_UNSUPPORTED")
            .expect("custom toolchain diagnostic");
        assert!(
            diagnostic
                .message
                .contains("vendor-fork does not name a Rust release channel"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn rust_release_channels_are_told_apart_from_other_names() {
        for channel in [
            "stable",
            "beta",
            "nightly",
            "nightly-2026-12-01",
            "1.93",
            "1.101.0",
            "1.101.0-beta",
            "1.101.0-beta.2",
            "1.93.1-2026-01-22",
        ] {
            assert!(is_rust_release_channel(channel), "{channel}");
        }
        for channel in [
            "",
            "vendor-fork",
            "nightly-local",
            "stable-fork",
            "stable2",
            "1",
            "1.",
            "1.x",
            "1.2.3.4",
            "12.1",
            "1.1000.0",
            "1.2.345",
            "1.80-patched",
            "1.93.1-mycorp",
            "1.93.1-beta.x",
            "1.93.1-beta.123",
            "nightly-2026-12",
            "1.93.1-x86_64-unknown-linux-gnu",
        ] {
            assert!(!is_rust_release_channel(channel), "{channel}");
        }
    }

    #[test]
    fn malformed_toolchain_declaration_fails_closed_for_hir() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("src")).unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname='malformed-toolchain'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("src/lib.rs"), "pub fn value() {}\n").unwrap();
        std::fs::write(
            temp.path().join("rust-toolchain.toml"),
            "[toolchain\nchannel='1.93.1'\n",
        )
        .unwrap();

        let result = scan(temp.path()).unwrap();
        assert_eq!(
            result.profile.properties["rust_hir_toolchain_status"],
            "unsupported"
        );
        assert_eq!(
            result.profile.properties["rust_toolchain_declaration_status"],
            "invalid"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "RUST_TOOLCHAIN_INVALID")
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "RUST_HIR_SCAFFOLD_READY")
        );
    }

    #[cfg(unix)]
    #[test]
    fn external_toolchain_symlink_fails_closed_for_hir() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='linked-toolchain'\nversion='0.1.0'\nedition='2024'\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn value() {}\n").unwrap();
        let outside = temp.path().join("rust-toolchain.toml");
        std::fs::write(&outside, "[toolchain]\nchannel='1.93.1'\n").unwrap();
        symlink(&outside, root.join("rust-toolchain.toml")).unwrap();

        let result = scan(&root).unwrap();
        assert_eq!(
            result.profile.properties["rust_hir_toolchain_status"],
            "unsupported"
        );
        assert_eq!(
            result.profile.properties["rust_toolchain_declaration_status"],
            "invalid"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "RUST_TOOLCHAIN_INVALID")
        );
    }

    #[test]
    fn profile_identity_includes_effective_target_and_configuration() {
        let default_features = vec!["default".to_owned()];
        let no_values: Vec<String> = Vec::new();
        let linux = rust_profile_id(
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
            &no_values,
            &default_features,
            &no_values,
            "check",
        );
        let same_linux = rust_profile_id(
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
            &no_values,
            &default_features,
            &no_values,
            "check",
        );
        let macos = rust_profile_id(
            "aarch64-apple-darwin",
            "aarch64-apple-darwin",
            &no_values,
            &default_features,
            &no_values,
            "check",
        );
        let requested = vec!["full".to_owned()];
        let expanded = vec!["default".to_owned(), "full".to_owned()];
        let with_feature = rust_profile_id(
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
            &requested,
            &expanded,
            &no_values,
            "check",
        );
        let test_mode = rust_profile_id(
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
            &no_values,
            &default_features,
            &no_values,
            "test",
        );

        assert_eq!(linux, same_linux);
        assert_ne!(linux, macos);
        assert_ne!(linux, with_feature);
        assert_ne!(linux, test_mode);
        assert!(linux.starts_with("profile:sha256:"));
    }
}
