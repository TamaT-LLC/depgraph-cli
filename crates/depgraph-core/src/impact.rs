use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{Read, Write},
    path::{Component, Path},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use depgraph_protocol::stable_id_from_value;
use depgraph_store::{EdgeRecord, GraphSnapshot, NodeRecord, RuntimeEdgeContext};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    query::{
        GraphQueryFilter, PathStep, PathStepMaterializer, filter_allows, filter_names,
        render_condition, resolve_selector_bounded_cancellable,
    },
    service_limits::{
        MAX_DEPENDENCY_PATH_STEPS, MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS, MAX_IMPACT_MATERIALIZED_PATH_STEPS,
    },
    worker::resolve_safe_executable,
};

const MAX_GIT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHANGED_PATHS: usize = 100_000;
pub const IMPACT_QUERY_CACHE_SCHEMA_VERSION: &str = "depgraph-impact-query-cache-v1";

#[derive(Debug, thiserror::Error)]
#[error("impact dependency-path materialization exceeded its service bound")]
struct ImpactPathMaterializationExhausted {
    limit: crate::DepgraphResourceLimit,
    maximum: usize,
}

#[derive(Debug, thiserror::Error)]
#[error("impact runtime-context preprocessing exceeded its service bound")]
struct ImpactRuntimeContextIndexExhausted {
    limit: crate::DepgraphResourceLimit,
    maximum: usize,
}

#[derive(Debug, thiserror::Error)]
#[error("impact changed-set preprocessing exceeded its service bound")]
struct ImpactChangedSetPreprocessingExhausted {
    limit: crate::DepgraphResourceLimit,
    maximum: usize,
}

#[cfg(test)]
pub(crate) fn changed_set_preprocessing_exhausted_for_test() -> anyhow::Error {
    ImpactChangedSetPreprocessingExhausted {
        limit: crate::DepgraphResourceLimit::ChangedPaths,
        maximum: MAX_CHANGED_PATHS,
    }
    .into()
}

#[derive(Debug, thiserror::Error)]
#[error("impact adjacency preprocessing exceeded its service bound")]
struct ImpactAdjacencyPreprocessingExhausted {
    limit: crate::DepgraphResourceLimit,
    maximum: usize,
}

#[derive(Debug, thiserror::Error)]
#[error("impact changed-path attribution exceeded its service bound")]
struct ImpactChangedPathAttributionExhausted {
    limit: crate::DepgraphResourceLimit,
    maximum: usize,
}

/// The service bound an impact failure hit, for `resource_limit` details
/// (Issue #581). `None` for failures that are not impact bounds.
pub(crate) fn resource_limit(error: &anyhow::Error) -> Option<(crate::DepgraphResourceLimit, u64)> {
    let bound = |limit: crate::DepgraphResourceLimit, maximum: usize| {
        Some((limit, u64::try_from(maximum).unwrap_or(u64::MAX)))
    };
    if let Some(error) = error.downcast_ref::<ImpactPathMaterializationExhausted>() {
        return bound(error.limit, error.maximum);
    }
    if let Some(error) = error.downcast_ref::<ImpactRuntimeContextIndexExhausted>() {
        return bound(error.limit, error.maximum);
    }
    if let Some(error) = error.downcast_ref::<ImpactChangedSetPreprocessingExhausted>() {
        return bound(error.limit, error.maximum);
    }
    if let Some(error) = error.downcast_ref::<ImpactAdjacencyPreprocessingExhausted>() {
        return bound(error.limit, error.maximum);
    }
    if let Some(error) = error.downcast_ref::<ImpactChangedPathAttributionExhausted>() {
        return bound(error.limit, error.maximum);
    }
    if let Some(maximum) = crate::query::preprocessing_work_limit(error) {
        return bound(
            crate::DepgraphResourceLimit::PreprocessingWorkItems,
            maximum,
        );
    }
    None
}

pub(crate) fn is_resource_exhausted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ImpactPathMaterializationExhausted>()
        .is_some()
        || error
            .downcast_ref::<ImpactRuntimeContextIndexExhausted>()
            .is_some()
        || error
            .downcast_ref::<ImpactChangedSetPreprocessingExhausted>()
            .is_some()
        || error
            .downcast_ref::<ImpactAdjacencyPreprocessingExhausted>()
            .is_some()
        || error
            .downcast_ref::<ImpactChangedPathAttributionExhausted>()
            .is_some()
        || crate::query::is_resource_exhausted(error)
}

pub(crate) fn is_integrity(error: &anyhow::Error) -> bool {
    crate::query::is_integrity(error)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GitChange {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similarity: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitChangedSet {
    pub requested_ref: String,
    pub resolved_ref: String,
    pub merge_base: String,
    pub head: String,
    pub repository_prefix: String,
    pub changes: Vec<GitChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitChurn {
    pub head: String,
    pub counts_by_path: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedNodeMapping {
    pub change: GitChange,
    pub old_node_ids: Vec<String>,
    pub new_node_ids: Vec<String>,
    pub correlated_node_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactFilters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<usize>,
    pub profiles: Vec<String>,
    pub conditions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub phases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_edge_kinds: Vec<String>,
    pub max_nodes: usize,
    pub max_edges: usize,
}

impl ImpactFilters {
    pub fn new(
        depth: Option<usize>,
        profiles: Vec<String>,
        conditions: Vec<String>,
        max_nodes: usize,
        max_edges: usize,
    ) -> Result<Self> {
        if max_nodes == 0 {
            bail!("impact max-nodes must be greater than zero");
        }
        if max_edges == 0 {
            bail!("impact max-edges must be greater than zero");
        }
        Ok(Self {
            depth,
            profiles: normalize_filter("profile", profiles)?,
            conditions: normalize_filter("condition", conditions)?,
            phases: Vec::new(),
            sessions: Vec::new(),
            environments: Vec::new(),
            edge_kinds: Vec::new(),
            exclude_edge_kinds: Vec::new(),
            max_nodes,
            max_edges,
        })
    }

    pub fn with_runtime_filters(
        mut self,
        phases: Vec<String>,
        sessions: Vec<String>,
        environments: Vec<String>,
    ) -> Result<Self> {
        self.phases = normalize_filter("phase", phases)?;
        self.sessions = normalize_filter("session", sessions)?;
        self.environments = normalize_filter("environment", environments)?;
        Ok(self)
    }

    /// 許可リストが空なら全種別を対象にし、除外リストを常に優先する。
    pub fn with_edge_kind_filters(
        mut self,
        edge_kinds: Vec<String>,
        exclude_edge_kinds: Vec<String>,
    ) -> Result<Self> {
        self.edge_kinds = normalize_filter("edge-kind", edge_kinds)?;
        self.exclude_edge_kinds = normalize_filter("exclude-edge-kind", exclude_edge_kinds)?;
        Ok(self)
    }

    // 公開フィールドや JSON 経由で順不同のリストを受け取る場合もある。
    pub(crate) fn sort_edge_kinds(&mut self) {
        self.edge_kinds.sort_unstable();
        self.exclude_edge_kinds.sort_unstable();
    }

    /// Whether the filters read the runtime evidence of an edge.
    pub(crate) fn needs_runtime_context(&self) -> bool {
        !self.sessions.is_empty() || !self.environments.is_empty()
    }

    /// Whether an edge of this kind, phase and profile can match the filters.
    pub(crate) fn allows_edge_axes(&self, kind: &str, phase: &str, profile_id: &str) -> bool {
        filter_allows(&self.edge_kinds, kind)
            && !filter_names(&self.exclude_edge_kinds, kind)
            && filter_allows(&self.profiles, profile_id)
            && filter_allows(&self.phases, phase)
    }

    fn matches(
        &self,
        edge: &EdgeRecord,
        runtime_contexts: Option<&BTreeMap<String, RuntimeEdgeContext>>,
    ) -> bool {
        let structural = self.allows_edge_axes(&edge.kind, &edge.phase, &edge.profile_id)
            && (self.conditions.is_empty()
                || self
                    .conditions
                    .binary_search(&render_condition(&edge.condition))
                    .is_ok());
        if !structural {
            return false;
        }
        if !self.needs_runtime_context() {
            return true;
        }
        if edge.phase != "runtime" {
            return false;
        }
        let Some(context) = runtime_contexts.and_then(|contexts| contexts.get(&edge.id)) else {
            return false;
        };
        let session_matches = self.sessions.is_empty()
            || context
                .session_ids
                .iter()
                .chain(context.source_session_ids.iter())
                .any(|value| self.sessions.binary_search(value).is_ok());
        let environment_matches = self.environments.is_empty()
            || context
                .environment_names
                .iter()
                .chain(context.runtimes.iter())
                .chain(context.regions.iter())
                .any(|value| self.environments.binary_search(value).is_ok());
        session_matches && environment_matches
    }
}

fn normalize_filter(name: &str, values: Vec<String>) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            bail!("impact {name} filter must not be empty");
        }
        normalized.push(value.to_owned());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactDiagnostic {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactNode {
    pub node: NodeRecord,
    pub depth: usize,
    pub changed_node_id: String,
    pub dependency_path: Vec<PathStep>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactResult {
    pub root: NodeRecord,
    pub root_impacted: bool,
    pub complete: bool,
    pub filters: ImpactFilters,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_set: Option<GitChangedSet>,
    pub mappings: Vec<ChangedNodeMapping>,
    pub changed_nodes: Vec<NodeRecord>,
    pub impacts: Vec<ImpactNode>,
    pub diagnostics: Vec<ImpactDiagnostic>,
}

/// JSON discriminator of [`ChangedSetImpactResult`].
pub const CHANGED_SET_IMPACT_MODE: &str = "changed_set";
/// Unmapped reason for a change Git reports as deleted.
pub const UNMAPPED_REASON_DELETED: &str = "deleted";
/// Unmapped reason for a change whose paths are absent from the snapshot.
pub const UNMAPPED_REASON_NOT_IN_SNAPSHOT: &str = "not_in_snapshot";
const GIT_STATUS_DELETED: &str = "deleted";

/// Reverse impact of a whole Git changed set, computed from every mapped
/// changed node at once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangedSetImpactResult {
    /// Always [`CHANGED_SET_IMPACT_MODE`].
    pub mode: String,
    pub complete: bool,
    pub filters: ImpactFilters,
    pub changed_set: GitChangedSet,
    pub mappings: Vec<ChangedNodeMapping>,
    pub changed_nodes: Vec<NodeRecord>,
    pub unmapped: Vec<UnmappedChange>,
    pub impacts: Vec<ChangedSetImpactNode>,
    pub diagnostics: Vec<ImpactDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangedSetImpactNode {
    pub node: NodeRecord,
    /// Distance from the nearest changed node; changed nodes themselves are 0.
    pub depth: usize,
    /// The changed node that ends `dependency_path`.
    pub changed_node_id: String,
    /// Every changed path that reaches this node, sorted and deduplicated.
    pub changed_paths: Vec<String>,
    pub dependency_path: Vec<PathStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmappedChange {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,
    /// [`UNMAPPED_REASON_DELETED`] or [`UNMAPPED_REASON_NOT_IN_SNAPSHOT`].
    pub reason: String,
}

pub fn impact_query_cache_key(
    snapshot_id: &str,
    selector: &str,
    filters: &ImpactFilters,
) -> String {
    let mut key = json!({
        "schema": IMPACT_QUERY_CACHE_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "selector": selector,
        "filters": filters,
    });
    // 旧バージョンが部分一致で解決した file: の結果は再利用しない。
    if selector.starts_with("file:") {
        key["exact_file"] = json!(true);
    }
    stable_id_from_value("impact-query", &key)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GitChangeKey {
    status: String,
    similarity: Option<u8>,
    old_path: Option<String>,
    new_path: Option<String>,
}

pub fn read_git_changed_set(root: &Path, requested_ref: &str) -> Result<GitChangedSet> {
    read_git_changed_set_cancellable(root, requested_ref, || false)
}

pub(crate) fn read_git_changed_set_cancellable(
    root: &Path,
    requested_ref: &str,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<GitChangedSet> {
    validate_git_ref(requested_ref)?;
    check_cancelled(&mut is_cancelled)?;
    let root = root
        .canonicalize()
        .with_context(|| format!("scan root {} is unavailable", root.display()))?;
    let git = resolve_safe_executable("git", &root)?;
    let prefix = git_text_cancellable(
        &git,
        &root,
        ["rev-parse", "--show-prefix"],
        &mut is_cancelled,
    )?;
    let prefix = normalize_repository_prefix(&prefix)?;
    let repository_root = git_text_cancellable(
        &git,
        &root,
        ["rev-parse", "--show-toplevel"],
        &mut is_cancelled,
    )?;
    let repository_root = Path::new(&repository_root)
        .canonicalize()
        .context("Git repository root is unavailable")?;
    if !root.starts_with(&repository_root) {
        bail!("security policy violation: Git repository root does not contain the scan root");
    }
    let head = resolve_commit_cancellable(&git, &repository_root, "HEAD", &mut is_cancelled)?;
    let resolved_ref =
        resolve_commit_cancellable(&git, &repository_root, requested_ref, &mut is_cancelled)?;
    let merge_base = git_text_cancellable(
        &git,
        &repository_root,
        ["merge-base", &resolved_ref, &head],
        &mut is_cancelled,
    )?;
    validate_object_id("merge base", &merge_base)?;

    let mut changes = BTreeMap::<GitChangeKey, BTreeSet<String>>::new();
    let committed = git_bytes_cancellable(
        &git,
        &repository_root,
        [
            "diff",
            "--name-status",
            "-z",
            "--find-renames",
            "--find-copies",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            &merge_base,
            &head,
        ],
        &mut is_cancelled,
    )?;
    parse_name_status_into(
        &committed,
        "committed",
        &prefix,
        &mut changes,
        MAX_CHANGED_PATHS,
        &mut is_cancelled,
    )?;
    drop(committed);
    let worktree = git_bytes_cancellable(
        &git,
        &repository_root,
        [
            "diff",
            "--name-status",
            "-z",
            "--find-renames",
            "--find-copies",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            &head,
        ],
        &mut is_cancelled,
    )?;
    parse_name_status_into(
        &worktree,
        "worktree",
        &prefix,
        &mut changes,
        MAX_CHANGED_PATHS,
        &mut is_cancelled,
    )?;
    drop(worktree);
    let untracked = git_bytes_cancellable(
        &git,
        &repository_root,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        &mut is_cancelled,
    )?;
    parse_untracked_paths_into(
        &untracked,
        &prefix,
        &mut changes,
        MAX_CHANGED_PATHS,
        &mut is_cancelled,
    )?;

    let mut finalized_changes = Vec::with_capacity(changes.len());
    for (key, sources) in changes {
        check_cancelled(&mut is_cancelled)?;
        finalized_changes.push(GitChange {
            status: key.status,
            similarity: key.similarity,
            old_path: key.old_path,
            new_path: key.new_path,
            sources: sources.into_iter().collect(),
        });
    }

    Ok(GitChangedSet {
        requested_ref: requested_ref.to_owned(),
        resolved_ref,
        merge_base: merge_base.to_ascii_lowercase(),
        head,
        repository_prefix: prefix,
        changes: finalized_changes,
    })
}

pub(crate) fn read_git_churn_cancellable(
    root: &Path,
    maximum_commits: u32,
    path_filters: &[String],
    is_cancelled: impl FnMut() -> bool,
) -> Result<GitChurn> {
    read_git_churn_with_output_limit_cancellable(
        root,
        maximum_commits,
        path_filters,
        MAX_GIT_OUTPUT_BYTES,
        is_cancelled,
    )
}

fn read_git_churn_with_output_limit_cancellable(
    root: &Path,
    maximum_commits: u32,
    path_filters: &[String],
    maximum_output_bytes: usize,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<GitChurn> {
    if maximum_commits == 0 {
        bail!("Git churn commit limit must be greater than zero");
    }
    let normalized_filters = path_filters
        .iter()
        .map(|path| normalize_git_path(path.trim_end_matches('/')))
        .collect::<Result<Vec<_>>>()?;
    check_cancelled(&mut is_cancelled)?;
    let root = root
        .canonicalize()
        .with_context(|| format!("scan root {} is unavailable", root.display()))?;
    let git = resolve_safe_executable("git", &root)?;
    let prefix = git_text_cancellable(
        &git,
        &root,
        ["rev-parse", "--show-prefix"],
        &mut is_cancelled,
    )?;
    let prefix = normalize_repository_prefix(&prefix)?;
    let repository_root = git_text_cancellable(
        &git,
        &root,
        ["rev-parse", "--show-toplevel"],
        &mut is_cancelled,
    )?;
    let repository_root = Path::new(&repository_root)
        .canonicalize()
        .context("Git repository root is unavailable")?;
    if !root.starts_with(&repository_root) {
        bail!("security policy violation: Git repository root does not contain the scan root");
    }
    let head = resolve_commit_cancellable(&git, &repository_root, "HEAD", &mut is_cancelled)?;
    let maximum = format!("--max-count={maximum_commits}");
    let commit_bytes = git_bytes_cancellable(
        &git,
        &repository_root,
        [
            "log",
            "-z",
            "--format=%H",
            maximum.as_str(),
            "--end-of-options",
            head.as_str(),
        ],
        &mut is_cancelled,
    )?;
    let mut commits = Vec::new();
    for field in nul_fields(&commit_bytes) {
        check_cancelled(&mut is_cancelled)?;
        let oid = parse_utf8_field(field, "Git commit ID")?;
        validate_object_id("Git commit", &oid)?;
        commits.push(oid);
    }

    let mut counts_by_path = BTreeMap::<String, u64>::new();
    let mut path_occurrences = 0_usize;
    if !commits.is_empty() {
        read_git_churn_diff_tree_chunk(
            &git,
            &repository_root,
            &prefix,
            &commits,
            maximum_output_bytes,
            &mut is_cancelled,
            &mut |path| {
                if path_occurrences >= MAX_CHANGED_PATHS {
                    return Err(ImpactChangedSetPreprocessingExhausted {
                        limit: crate::DepgraphResourceLimit::ChangedPaths,
                        maximum: MAX_CHANGED_PATHS,
                    }
                    .into());
                }
                path_occurrences += 1;
                if normalized_filters.is_empty()
                    || normalized_filters
                        .iter()
                        .any(|filter| path_matches_filter(&path, filter))
                {
                    let count = counts_by_path.entry(path).or_insert(0);
                    *count = count.saturating_add(1);
                }
                Ok(())
            },
        )?;
    }
    Ok(GitChurn {
        head,
        counts_by_path,
    })
}

fn is_input_bytes_exhausted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ImpactChangedSetPreprocessingExhausted>()
        .is_some_and(|exhausted| exhausted.limit == crate::DepgraphResourceLimit::InputBytes)
}

fn read_git_churn_diff_tree_chunk(
    git: &Path,
    repository_root: &Path,
    prefix: &str,
    commits: &[String],
    maximum_output_bytes: usize,
    is_cancelled: &mut impl FnMut() -> bool,
    visit: &mut impl FnMut(String) -> Result<()>,
) -> Result<()> {
    if commits.is_empty() {
        return Ok(());
    }
    check_cancelled(is_cancelled)?;
    let stdin_len = commits.iter().map(|oid| oid.len() + 1).sum();
    let mut commit_stdin = Vec::with_capacity(stdin_len);
    for oid in commits {
        commit_stdin.extend_from_slice(oid.as_bytes());
        commit_stdin.push(b'\n');
    }
    let pathspec = (!prefix.is_empty()).then(|| format!(":(top,literal){prefix}"));
    let mut args = vec![
        "diff-tree",
        "--stdin",
        "--root",
        "--no-commit-id",
        "--name-only",
        "-r",
        "-z",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=none",
    ];
    if let Some(pathspec) = pathspec.as_deref() {
        args.push("--");
        args.push(pathspec);
    }
    match git_bytes_with_stdin_and_limit_cancellable(
        git,
        repository_root,
        args,
        Some(commit_stdin),
        maximum_output_bytes,
        is_cancelled,
    ) {
        Ok(paths) => parse_nul_paths(&paths, prefix, is_cancelled, visit),
        Err(error) if is_input_bytes_exhausted(&error) && commits.len() > 1 => {
            // Preserve the per-commit output byte bound: if a batched invocation
            // exceeds the byte cap across multiple commits, bisect until each
            // chunk fits or a single commit genuinely exceeds the cap.
            let mid = commits.len() / 2;
            read_git_churn_diff_tree_chunk(
                git,
                repository_root,
                prefix,
                &commits[..mid],
                maximum_output_bytes,
                is_cancelled,
                visit,
            )?;
            read_git_churn_diff_tree_chunk(
                git,
                repository_root,
                prefix,
                &commits[mid..],
                maximum_output_bytes,
                is_cancelled,
                visit,
            )
        }
        Err(error) => Err(error),
    }
}

fn path_matches_filter(path: &str, filter: &str) -> bool {
    path == filter
        || path
            .strip_prefix(filter)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn validate_git_ref(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 512
        || value.starts_with('-')
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        bail!("Git ref is invalid");
    }
    Ok(())
}

fn resolve_commit_cancellable(
    git: &Path,
    root: &Path,
    value: &str,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<String> {
    let revision = format!("{value}^{{commit}}");
    let resolved = git_text_cancellable(
        git,
        root,
        ["rev-parse", "--verify", "--end-of-options", &revision],
        is_cancelled,
    )
    .with_context(|| format!("Git ref {value:?} does not resolve to a commit"))?;
    validate_object_id("Git ref", &resolved)?;
    Ok(resolved.to_ascii_lowercase())
}

fn validate_object_id(name: &str, value: &str) -> Result<()> {
    if !(40..=64).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("{name} returned an invalid object ID");
    }
    Ok(())
}

fn git_text_cancellable<'a>(
    git: &Path,
    root: &Path,
    args: impl IntoIterator<Item = &'a str>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<String> {
    let bytes = git_bytes_cancellable(git, root, args, is_cancelled)?;
    let value = String::from_utf8(bytes).context("Git returned non-UTF-8 metadata")?;
    Ok(value.trim().to_owned())
}

fn git_bytes_cancellable<'a>(
    git: &Path,
    root: &Path,
    args: impl IntoIterator<Item = &'a str>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<u8>> {
    git_bytes_with_stdin_cancellable(git, root, args, None, is_cancelled)
}

fn git_bytes_with_stdin_cancellable<'a>(
    git: &Path,
    root: &Path,
    args: impl IntoIterator<Item = &'a str>,
    stdin_input: Option<Vec<u8>>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<u8>> {
    git_bytes_with_stdin_and_limit_cancellable(
        git,
        root,
        args,
        stdin_input,
        MAX_GIT_OUTPUT_BYTES,
        is_cancelled,
    )
}

fn git_bytes_with_stdin_and_limit_cancellable<'a>(
    git: &Path,
    root: &Path,
    args: impl IntoIterator<Item = &'a str>,
    stdin_input: Option<Vec<u8>>,
    maximum_output_bytes: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<u8>> {
    check_cancelled(is_cancelled)?;
    let mut command = Command::new(git);
    command
        .args([
            "--no-pager",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.external=",
            "-c",
            "maintenance.auto=false",
            "-C",
        ])
        .arg(root)
        .args(args)
        .env("PAGER", "cat")
        .stdin(if stdin_input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            command.env_remove(key);
        }
    }
    command
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_PAGER", "cat");
    run_bounded_child_cancellable(command, stdin_input, maximum_output_bytes, is_cancelled)
}

fn run_bounded_child_cancellable(
    mut command: Command,
    stdin_input: Option<Vec<u8>>,
    maximum_output_bytes: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<u8>> {
    let mut child = command
        .spawn()
        .context("failed to run read-only Git query")?;
    let stop_stdin = Arc::new(AtomicBool::new(false));
    let stdin_writer = if let Some(input) = stdin_input {
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Git stdin pipe is unavailable");
        };
        let stop_flag = Arc::clone(&stop_stdin);
        Some(thread::spawn(move || {
            write_stdin_pipe(stdin, &input, &stop_flag)
        }))
    } else {
        None
    };
    let Some(stdout) = child.stdout.take() else {
        stop_stdin.store(true, Ordering::Release);
        let _ = child.kill();
        let _ = child.wait();
        if let Some(writer) = stdin_writer {
            let _ = writer.join();
        }
        bail!("Git stdout pipe is unavailable");
    };
    let Some(stderr) = child.stderr.take() else {
        stop_stdin.store(true, Ordering::Release);
        let _ = child.kill();
        let _ = child.wait();
        if let Some(writer) = stdin_writer {
            let _ = writer.join();
        }
        bail!("Git stderr pipe is unavailable");
    };
    let overflow = Arc::new(AtomicBool::new(false));
    let stdout_overflow = Arc::clone(&overflow);
    let stderr_overflow = Arc::clone(&overflow);
    let stdout_reader =
        thread::spawn(move || read_bounded_pipe(stdout, maximum_output_bytes, &stdout_overflow));
    let stderr_reader =
        thread::spawn(move || read_bounded_pipe(stderr, maximum_output_bytes, &stderr_overflow));
    let mut poll_ms = 1_u64;
    let status = loop {
        if is_cancelled() {
            stop_stdin.store(true, Ordering::Release);
            kill_reap_and_join(&mut child, stdin_writer, stdout_reader, stderr_reader);
            bail!("Git changed-set query was cancelled");
        }
        if overflow.load(Ordering::Acquire) {
            stop_stdin.store(true, Ordering::Release);
            kill_reap_and_join(&mut child, stdin_writer, stdout_reader, stderr_reader);
            check_cancelled(is_cancelled)?;
            return Err(ImpactChangedSetPreprocessingExhausted {
                limit: crate::DepgraphResourceLimit::InputBytes,
                maximum: maximum_output_bytes,
            }
            .into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(_) => {
                stop_stdin.store(true, Ordering::Release);
                kill_reap_and_join(&mut child, stdin_writer, stdout_reader, stderr_reader);
                bail!("failed to poll read-only Git query");
            }
        }
        thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms * 2).min(5);
    };
    let stdin_result = match stdin_writer {
        Some(writer) => Some(
            writer
                .join()
                .map_err(|_| anyhow::anyhow!("Git stdin writer failed"))?,
        ),
        None => None,
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| anyhow::anyhow!("Git stdout reader failed"))?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("Git stderr reader failed"))?;
    check_cancelled(is_cancelled)?;
    if overflow.load(Ordering::Acquire) {
        return Err(ImpactChangedSetPreprocessingExhausted {
            limit: crate::DepgraphResourceLimit::InputBytes,
            maximum: maximum_output_bytes,
        }
        .into());
    }
    let stdout = stdout?;
    stderr?;
    if !status.success() {
        bail!("read-only Git query failed");
    }
    if let Some(stdin_result) = stdin_result {
        stdin_result?;
    }
    Ok(stdout)
}

fn write_stdin_pipe(mut pipe: impl Write, input: &[u8], stop: &AtomicBool) -> std::io::Result<()> {
    const CHUNK_BYTES: usize = 8 * 1024;

    for chunk in input.chunks(CHUNK_BYTES) {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match pipe.write_all(chunk) {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::BrokenPipe
                    || stop.load(Ordering::Acquire) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn kill_reap_and_join(
    child: &mut Child,
    stdin_writer: Option<thread::JoinHandle<std::io::Result<()>>>,
    stdout_reader: thread::JoinHandle<std::io::Result<Vec<u8>>>,
    stderr_reader: thread::JoinHandle<std::io::Result<Vec<u8>>>,
) {
    let _ = child.kill();
    let _ = child.wait();
    if let Some(writer) = stdin_writer {
        let _ = writer.join();
    }
    let _ = stdout_reader.join();
    let _ = stderr_reader.join();
}

fn read_bounded_pipe(
    mut pipe: impl Read,
    maximum_output_bytes: usize,
    overflow: &AtomicBool,
) -> std::io::Result<Vec<u8>> {
    const BUFFER_BYTES: usize = 8 * 1024;

    let mut bytes = Vec::with_capacity(maximum_output_bytes.min(BUFFER_BYTES));
    let mut buffer = [0_u8; BUFFER_BYTES];
    loop {
        let read = pipe.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let retained = maximum_output_bytes.saturating_sub(bytes.len()).min(read);
        bytes.extend_from_slice(&buffer[..retained]);
        if retained < read {
            overflow.store(true, Ordering::Release);
        }
    }
    Ok(bytes)
}

fn check_cancelled(is_cancelled: &mut (impl FnMut() -> bool + ?Sized)) -> Result<()> {
    if is_cancelled() {
        bail!("graph operation was cancelled");
    }
    Ok(())
}

fn normalize_repository_prefix(value: &str) -> Result<String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let value = value.trim_end_matches('/');
    let value = normalize_git_path(value)?;
    Ok(format!("{value}/"))
}

fn parse_name_status(
    bytes: &[u8],
    source: &str,
    prefix: &str,
    is_cancelled: &mut impl FnMut() -> bool,
    mut visit: impl FnMut(GitChange) -> Result<()>,
) -> Result<()> {
    let mut fields = nul_fields(bytes);
    while let Some(field) = fields.next() {
        check_cancelled(is_cancelled)?;
        let token = parse_utf8_field(field, "Git status")?;
        let (status, similarity, paths) = parse_status(&token)?;
        let first = parse_utf8_field(
            fields
                .next()
                .context("Git name-status output ended before its path fields")?,
            "Git path",
        )?;
        let second = if paths == 2 {
            Some(parse_utf8_field(
                fields
                    .next()
                    .context("Git name-status output ended before its path fields")?,
                "Git path",
            )?)
        } else {
            None
        };
        let (old_path, new_path) = if let Some(second) = second {
            (
                strip_repository_prefix(&first, prefix)?,
                strip_repository_prefix(&second, prefix)?,
            )
        } else if status == "deleted" {
            (strip_repository_prefix(&first, prefix)?, None)
        } else {
            (None, strip_repository_prefix(&first, prefix)?)
        };
        if old_path.is_none() && new_path.is_none() {
            continue;
        }
        visit(GitChange {
            status,
            similarity,
            old_path,
            new_path,
            sources: vec![source.to_owned()],
        })?;
    }
    Ok(())
}

fn parse_status(token: &str) -> Result<(String, Option<u8>, usize)> {
    let code = token
        .as_bytes()
        .first()
        .copied()
        .context("Git emitted an empty status")?;
    let (status, paths) = match code {
        b'A' => ("added", 1),
        b'M' => ("modified", 1),
        b'D' => ("deleted", 1),
        b'R' => ("renamed", 2),
        b'C' => ("copied", 2),
        b'T' => ("type_changed", 1),
        b'U' => ("unmerged", 1),
        _ => bail!("Git emitted unsupported name-status code {token:?}"),
    };
    let similarity = if matches!(code, b'R' | b'C') {
        let score = token[1..]
            .parse::<u8>()
            .with_context(|| format!("Git emitted invalid similarity score {token:?}"))?;
        if score > 100 {
            bail!("Git emitted invalid similarity score {token:?}");
        }
        Some(score)
    } else {
        if token.len() != 1 {
            bail!("Git emitted invalid name-status code {token:?}");
        }
        None
    };
    Ok((status.to_owned(), similarity, paths))
}

fn parse_nul_paths(
    bytes: &[u8],
    prefix: &str,
    is_cancelled: &mut impl FnMut() -> bool,
    mut visit: impl FnMut(String) -> Result<()>,
) -> Result<()> {
    for field in nul_fields(bytes) {
        check_cancelled(is_cancelled)?;
        let path = parse_utf8_field(field, "Git path")?;
        if let Some(path) = strip_repository_prefix(&path, prefix)? {
            visit(path)?;
        }
    }
    Ok(())
}

fn nul_fields(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|field| !field.is_empty())
}

fn parse_utf8_field(value: &[u8], name: &str) -> Result<String> {
    String::from_utf8(value.to_vec()).with_context(|| format!("{name} is not valid UTF-8"))
}

fn strip_repository_prefix(path: &str, prefix: &str) -> Result<Option<String>> {
    let path = normalize_git_path(path)?;
    if prefix.is_empty() {
        return Ok(Some(path));
    }
    Ok(path.strip_prefix(prefix).map(ToOwned::to_owned))
}

fn normalize_git_path(value: &str) -> Result<String> {
    if value.is_empty() || value.contains('\\') {
        bail!("Git emitted an unsafe repository path");
    }
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("Git emitted an unsafe repository path {value:?}");
    }
    Ok(value.to_owned())
}

fn parse_name_status_into(
    bytes: &[u8],
    source: &str,
    prefix: &str,
    changes: &mut BTreeMap<GitChangeKey, BTreeSet<String>>,
    maximum_changes: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    parse_name_status(bytes, source, prefix, is_cancelled, |change| {
        insert_change_bounded(changes, change, maximum_changes)
    })
}

fn parse_untracked_paths_into(
    bytes: &[u8],
    prefix: &str,
    changes: &mut BTreeMap<GitChangeKey, BTreeSet<String>>,
    maximum_changes: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    parse_nul_paths(bytes, prefix, is_cancelled, |path| {
        insert_change_bounded(
            changes,
            GitChange {
                status: "untracked".to_owned(),
                similarity: None,
                old_path: None,
                new_path: Some(path),
                sources: vec!["worktree".to_owned()],
            },
            maximum_changes,
        )
    })
}

fn insert_change_bounded(
    changes: &mut BTreeMap<GitChangeKey, BTreeSet<String>>,
    change: GitChange,
    maximum_changes: usize,
) -> Result<()> {
    let key = GitChangeKey {
        status: change.status,
        similarity: change.similarity,
        old_path: change.old_path,
        new_path: change.new_path,
    };
    let at_capacity = changes.len() >= maximum_changes;
    match changes.entry(key) {
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            entry.get_mut().extend(change.sources);
        }
        std::collections::btree_map::Entry::Vacant(entry) => {
            if at_capacity {
                return Err(ImpactChangedSetPreprocessingExhausted {
                    limit: crate::DepgraphResourceLimit::ChangedPaths,
                    maximum: maximum_changes,
                }
                .into());
            }
            entry.insert(change.sources.into_iter().collect());
        }
    }
    Ok(())
}

// サービスを経由しない呼び出しも、全体走査の前にレコード総数を検査する。
fn check_snapshot_scan_limit(snapshot: &GraphSnapshot, maximum: usize) -> Result<()> {
    let records = snapshot
        .nodes
        .len()
        .saturating_add(snapshot.sites.len())
        .saturating_add(snapshot.edges.len())
        .saturating_add(snapshot.evidence.len());
    if records > maximum {
        return Err(ImpactChangedSetPreprocessingExhausted {
            limit: crate::DepgraphResourceLimit::PreprocessingWorkItems,
            maximum,
        }
        .into());
    }
    Ok(())
}

pub fn map_changed_set(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
) -> Result<Vec<ChangedNodeMapping>> {
    map_changed_set_cancellable(snapshot, changed_set, &mut || false)
}

pub(crate) fn map_changed_set_cancellable(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<ChangedNodeMapping>> {
    map_changed_set_with_limit(
        snapshot,
        changed_set,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        is_cancelled,
    )
}

fn map_changed_set_with_limit(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    maximum: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<ChangedNodeMapping>> {
    check_cancelled(is_cancelled)?;
    check_snapshot_scan_limit(snapshot, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS)?;
    let mut work = ImpactChangedSetWork::new(maximum, is_cancelled);
    let index = path_node_index_cancellable(snapshot, changed_set, &mut work)?;
    let mut mappings = Vec::with_capacity(changed_set.changes.len());
    for change in &changed_set.changes {
        work.step()?;
        let mut correlated = BTreeSet::new();
        let old_node_ids = copy_changed_node_ids(
            change.old_path.as_deref().and_then(|path| index.get(path)),
            &mut correlated,
            &mut work,
        )?;
        let new_node_ids = copy_changed_node_ids(
            change.new_path.as_deref().and_then(|path| index.get(path)),
            &mut correlated,
            &mut work,
        )?;
        let mut correlated_node_ids = Vec::with_capacity(correlated.len());
        for node_id in correlated {
            work.step()?;
            correlated_node_ids.push(node_id);
            #[cfg(test)]
            CHANGED_CORRELATED_ID_MATERIALIZATION_VISITS.fetch_add(1, Ordering::Relaxed);
        }
        let mut sources = Vec::with_capacity(change.sources.len());
        for source in &change.sources {
            work.step()?;
            sources.push(source.clone());
            #[cfg(test)]
            CHANGED_SOURCE_MATERIALIZATION_VISITS.fetch_add(1, Ordering::Relaxed);
        }
        mappings.push(ChangedNodeMapping {
            change: GitChange {
                status: change.status.clone(),
                similarity: change.similarity,
                old_path: change.old_path.clone(),
                new_path: change.new_path.clone(),
                sources,
            },
            old_node_ids,
            new_node_ids,
            correlated_node_ids,
        });
    }
    Ok(mappings)
}

/// The paths of the changed set that nodes and evidence can have. `step` is
/// called for each path.
///
/// Index keys are always valid normalized paths, and `normalize_git_path`
/// returns its input unchanged when it accepts it, so a lookup by a raw change
/// path can only hit a key equal to that raw path.
pub(crate) fn indexed_paths(
    changed_set: &GitChangedSet,
    mut step: impl FnMut() -> Result<()>,
) -> Result<BTreeSet<&str>> {
    let mut paths = BTreeSet::new();
    for change in &changed_set.changes {
        for path in [change.old_path.as_deref(), change.new_path.as_deref()]
            .into_iter()
            .flatten()
        {
            step()?;
            if normalize_git_path(path).is_ok() {
                paths.insert(path);
            }
        }
    }
    Ok(paths)
}

/// The paths by which a node with these properties is found.
pub(crate) fn node_paths(properties: &serde_json::Value) -> impl Iterator<Item = &str> {
    let own = ["path", "source_path", "manifest_path", "relative_path"]
        .into_iter()
        .map(|key| properties.get(key));
    let identity = properties.get("canonical_identity");
    let of_identity = ["path", "source_path", "relative_path"]
        .into_iter()
        .map(move |key| identity?.get(key));
    own.chain(of_identity).filter_map(|path| path?.as_str())
}

/// Builds the path-to-node index only for the paths named by the changed set.
///
/// The snapshot is already in memory, so scanning its records is a filter that
/// only polls cancellation. The work budget counts the changed paths and each
/// index entry that actually matches one of them, so a large repository with a
/// small change stays well inside the preprocessing limit.
fn path_node_index_cancellable(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    work: &mut ImpactChangedSetWork<'_>,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let changed_paths = indexed_paths(changed_set, || work.step())?;
    let mut index = BTreeMap::<String, BTreeSet<String>>::new();
    if changed_paths.is_empty() {
        return Ok(index);
    }
    for node in &snapshot.nodes {
        work.check_cancelled()?;
        #[cfg(test)]
        PATH_NODE_INDEX_NODE_VISITS.fetch_add(1, Ordering::Relaxed);
        for path in node_paths(&node.properties) {
            index_changed_node_path(&mut index, &changed_paths, path, &node.id, work)?;
        }
    }

    let mut site_paths = BTreeMap::<&str, Vec<&str>>::new();
    let mut edge_paths = BTreeMap::<&str, Vec<&str>>::new();
    for evidence in &snapshot.evidence {
        work.check_cancelled()?;
        #[cfg(test)]
        PATH_NODE_INDEX_EVIDENCE_VISITS.fetch_add(1, Ordering::Relaxed);
        let Some(&path) = changed_paths.get(evidence.path.as_str()) else {
            continue;
        };
        match evidence.owner_type.as_str() {
            "node" => {
                work.step()?;
                index
                    .entry(path.to_owned())
                    .or_default()
                    .insert(evidence.owner_id.clone());
            }
            "site" => {
                work.step()?;
                site_paths
                    .entry(evidence.owner_id.as_str())
                    .or_default()
                    .push(path);
            }
            "edge" => {
                work.step()?;
                edge_paths
                    .entry(evidence.owner_id.as_str())
                    .or_default()
                    .push(path);
            }
            _ => {}
        }
    }

    // A later record with a duplicate ID wins, matching a full ID map.
    let mut sites = BTreeMap::new();
    if !site_paths.is_empty() {
        for site in &snapshot.sites {
            work.check_cancelled()?;
            if site_paths.contains_key(site.id.as_str()) {
                #[cfg(test)]
                PATH_NODE_INDEX_SITE_VISITS.fetch_add(1, Ordering::Relaxed);
                sites.insert(site.id.as_str(), site);
            }
        }
    }
    let mut edges = BTreeMap::new();
    if !edge_paths.is_empty() {
        for edge in &snapshot.edges {
            work.check_cancelled()?;
            if edge_paths.contains_key(edge.id.as_str()) {
                #[cfg(test)]
                PATH_NODE_INDEX_EDGE_VISITS.fetch_add(1, Ordering::Relaxed);
                edges.insert(edge.id.as_str(), edge);
            }
        }
    }
    for (site_id, paths) in &site_paths {
        let Some(site) = sites.get(site_id) else {
            continue;
        };
        for path in paths {
            insert_changed_node_path(&mut index, path, &site.source, work)?;
        }
    }
    for (edge_id, paths) in &edge_paths {
        let Some(edge) = edges.get(edge_id) else {
            continue;
        };
        let indexes_target = matches!(
            edge.kind.as_str(),
            "declares" | "contains" | "defines" | "routes" | "instantiates"
        );
        for path in paths {
            insert_changed_node_path(&mut index, path, &edge.source, work)?;
            if indexes_target {
                insert_changed_node_path(&mut index, path, &edge.target, work)?;
            }
        }
    }
    Ok(index)
}

fn index_changed_node_path(
    index: &mut BTreeMap<String, BTreeSet<String>>,
    changed_paths: &BTreeSet<&str>,
    path: &str,
    node_id: &str,
    work: &mut ImpactChangedSetWork<'_>,
) -> Result<()> {
    if changed_paths.contains(path) {
        insert_changed_node_path(index, path, node_id, work)?;
    }
    Ok(())
}

fn insert_changed_node_path(
    index: &mut BTreeMap<String, BTreeSet<String>>,
    path: &str,
    node_id: &str,
    work: &mut ImpactChangedSetWork<'_>,
) -> Result<()> {
    work.step()?;
    index
        .entry(path.to_owned())
        .or_default()
        .insert(node_id.to_owned());
    Ok(())
}

fn copy_changed_node_ids(
    ids: Option<&BTreeSet<String>>,
    correlated: &mut BTreeSet<String>,
    work: &mut ImpactChangedSetWork<'_>,
) -> Result<Vec<String>> {
    let mut copied = Vec::with_capacity(ids.map_or(0, BTreeSet::len));
    for node_id in ids.into_iter().flatten() {
        work.step()?;
        #[cfg(test)]
        CHANGED_NODE_ID_COPY_VISITS.fetch_add(1, Ordering::Relaxed);
        copied.push(node_id.clone());
        work.step()?;
        correlated.insert(node_id.clone());
    }
    Ok(copied)
}

struct ImpactChangedSetWork<'a> {
    used: usize,
    maximum: usize,
    is_cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> ImpactChangedSetWork<'a> {
    fn new(maximum: usize, is_cancelled: &'a mut dyn FnMut() -> bool) -> Self {
        Self {
            used: 0,
            maximum,
            is_cancelled,
        }
    }

    fn check_cancelled(&mut self) -> Result<()> {
        check_cancelled(self.is_cancelled)
    }

    fn step(&mut self) -> Result<()> {
        check_cancelled(self.is_cancelled)?;
        if self.used >= self.maximum {
            return Err(ImpactChangedSetPreprocessingExhausted {
                limit: crate::DepgraphResourceLimit::PreprocessingWorkItems,
                maximum: self.maximum,
            }
            .into());
        }
        self.used += 1;
        #[cfg(test)]
        CHANGED_SET_WORK_ITEMS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
static PATH_NODE_INDEX_NODE_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PATH_NODE_INDEX_EVIDENCE_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PATH_NODE_INDEX_SITE_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static PATH_NODE_INDEX_EDGE_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CHANGED_NODE_ID_COPY_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CHANGED_CORRELATED_ID_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CHANGED_SOURCE_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static CHANGED_SET_WORK_ITEMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[derive(Default)]
struct TraversalBudget<'a> {
    node_ids: BTreeSet<&'a str>,
    edge_ids: BTreeSet<&'a str>,
    complete: bool,
    diagnostics: BTreeMap<String, ImpactDiagnostic>,
}

impl<'a> TraversalBudget<'a> {
    fn new(root_id: &'a str) -> Self {
        Self {
            node_ids: BTreeSet::from([root_id]),
            edge_ids: BTreeSet::new(),
            complete: true,
            diagnostics: BTreeMap::new(),
        }
    }

    /// A budget whose sources are admitted by the caller through `admit_node`.
    fn unseeded() -> Self {
        Self {
            complete: true,
            ..Self::default()
        }
    }

    fn admit_edge(&mut self, edge: &'a EdgeRecord, filters: &ImpactFilters) -> bool {
        if self.edge_ids.contains(edge.id.as_str()) {
            return true;
        }
        if self.edge_ids.len() >= filters.max_edges {
            self.limit(
                "impact_edge_limit_reached",
                format!(
                    "impact traversal stopped after {} unique edges (limit {})",
                    self.edge_ids.len(),
                    filters.max_edges
                ),
            );
            return false;
        }
        self.edge_ids.insert(edge.id.as_str());
        true
    }

    fn admit_node(&mut self, node_id: &'a str, filters: &ImpactFilters) -> bool {
        if self.node_ids.contains(node_id) {
            return true;
        }
        if self.node_ids.len() >= filters.max_nodes {
            self.limit(
                "impact_node_limit_reached",
                format!(
                    "impact traversal stopped after {} unique nodes (limit {})",
                    self.node_ids.len(),
                    filters.max_nodes
                ),
            );
            return false;
        }
        self.node_ids.insert(node_id);
        true
    }

    fn limit(&mut self, code: &str, message: String) {
        self.complete = false;
        self.diagnostics
            .entry(code.to_owned())
            .or_insert_with(|| ImpactDiagnostic {
                code: code.to_owned(),
                message,
            });
    }
}

pub fn impact(
    snapshot: &GraphSnapshot,
    selector: &str,
    changed_set: Option<&GitChangedSet>,
    filters: ImpactFilters,
) -> Result<ImpactResult> {
    impact_cancellable(snapshot, selector, changed_set, filters, || false)
}

pub(crate) fn impact_cancellable(
    snapshot: &GraphSnapshot,
    selector: &str,
    changed_set: Option<&GitChangedSet>,
    mut filters: ImpactFilters,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<ImpactResult> {
    check_cancelled(&mut is_cancelled)?;
    check_snapshot_scan_limit(snapshot, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS)?;
    filters.sort_edge_kinds();
    let root = resolve_selector_bounded_cancellable(
        snapshot,
        selector,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut is_cancelled,
    )?;
    let mut node_map = BTreeMap::new();
    for node in &snapshot.nodes {
        check_cancelled(&mut is_cancelled)?;
        node_map.insert(node.id.as_str(), node);
    }
    let mut edge_map = BTreeMap::new();
    for edge in &snapshot.edges {
        check_cancelled(&mut is_cancelled)?;
        edge_map.insert(edge.id.as_str(), edge);
    }
    let mappings = changed_set
        .map(|set| map_changed_set_cancellable(snapshot, set, &mut is_cancelled))
        .transpose()?
        .unwrap_or_default();
    let changed_ids = if changed_set.is_some() {
        changed_node_ids_cancellable(&mappings, &mut is_cancelled)?
    } else {
        BTreeSet::from([root.id.clone()])
    };
    let mut changed_nodes = Vec::new();
    for id in &changed_ids {
        check_cancelled(&mut is_cancelled)?;
        if let Some(&node) = node_map.get(id.as_str()) {
            changed_nodes.push(node.clone());
        }
    }
    let mut budget = TraversalBudget::new(root.id.as_str());
    let runtime_contexts =
        runtime_context_index_cancellable(snapshot, &filters, &mut is_cancelled)?;
    let root_path = if changed_ids.contains(&root.id) {
        Some(Vec::new())
    } else if changed_ids.is_empty() {
        None
    } else {
        let forward = adjacency_cancellable(
            snapshot,
            false,
            &filters,
            runtime_contexts.as_ref(),
            &mut is_cancelled,
        )?;
        shortest_path_to_changed(
            root.id.as_str(),
            &changed_ids,
            &forward,
            &edge_map,
            &filters,
            &mut budget,
            &mut is_cancelled,
        )?
    };
    let root_impacted = root_path.is_some();
    let mut impacts = Vec::new();
    if let Some(root_path) = root_path {
        let reverse = adjacency_cancellable(
            snapshot,
            true,
            &filters,
            runtime_contexts.as_ref(),
            &mut is_cancelled,
        )?;
        let changed_node_id = root_path
            .last()
            .map(|edge: &&EdgeRecord| edge.target.clone())
            .unwrap_or_else(|| root.id.clone());
        let scoped = reverse_path_index(
            root.id.as_str(),
            &reverse,
            &filters,
            &mut budget,
            &mut is_cancelled,
        )?;
        preflight_path_materialization(&scoped, root_path.len(), &node_map, &mut is_cancelled)?;
        let evidence_filter = GraphQueryFilter {
            phases: filters.phases.clone(),
            profiles: filters.profiles.clone(),
            sessions: filters.sessions.clone(),
            environments: filters.environments.clone(),
        };
        let mut projection_edges = Vec::new();
        for &edge_id in scoped.successor.values() {
            check_cancelled(&mut is_cancelled)?;
            projection_edges.push(
                edge_map
                    .get(edge_id)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("impact reverse path edge is unavailable"))?,
            );
        }
        for &edge in &root_path {
            check_cancelled(&mut is_cancelled)?;
            projection_edges.push(edge);
        }
        let mut path_steps = PathStepMaterializer::new(
            snapshot,
            &evidence_filter,
            projection_edges.iter().copied(),
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            &mut is_cancelled,
        )?;
        for (node_id, depth) in scoped.depths {
            check_cancelled(&mut is_cancelled)?;
            let Some(&node) = node_map.get(node_id) else {
                continue;
            };
            let path_length = depth + root_path.len();
            let mut dependency_path = Vec::with_capacity(path_length);
            let mut current = node_id;
            while current != root.id.as_str() {
                check_cancelled(&mut is_cancelled)?;
                let &edge_id = scoped.successor.get(current).ok_or_else(|| {
                    anyhow::anyhow!("impact reverse path successor is unavailable")
                })?;
                let edge = edge_map
                    .get(edge_id)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("impact reverse path edge is unavailable"))?;
                dependency_path.push(path_steps.materialize(edge, &mut is_cancelled)?);
                current = edge.target.as_str();
            }
            for &edge in &root_path {
                check_cancelled(&mut is_cancelled)?;
                dependency_path.push(path_steps.materialize(edge, &mut is_cancelled)?);
            }
            impacts.push(ImpactNode {
                node: node.clone(),
                depth,
                changed_node_id: changed_node_id.clone(),
                dependency_path,
            });
        }
    }

    let complete = budget.complete;
    let mut diagnostics = keyed_budget_diagnostics(budget);
    if changed_set.is_some() {
        insert_unmapped_diagnostics(&mappings, &mut diagnostics, &mut is_cancelled)?;
    }
    let finalized_diagnostics = finalize_diagnostics(diagnostics, &mut is_cancelled)?;

    Ok(ImpactResult {
        root,
        root_impacted,
        complete,
        filters,
        changed_set: changed_set.cloned(),
        mappings,
        changed_nodes,
        impacts,
        diagnostics: finalized_diagnostics,
    })
}

/// 相対パスを重複排除して逆方向に探索する。Git は参照しない。
/// 結果の Git 参照とリビジョンは空文字列、各変更の sources は ["paths"] とする。
pub fn impact_paths_set(
    snapshot: &GraphSnapshot,
    paths: impl IntoIterator<Item = impl AsRef<str>>,
    filters: ImpactFilters,
) -> Result<ChangedSetImpactResult> {
    let changed_set = paths_changed_set(paths, || false)?;
    impact_changed_set(snapshot, &changed_set, filters)
}

pub(crate) fn paths_changed_set(
    paths: impl IntoIterator<Item = impl AsRef<str>>,
    mut is_cancelled: impl FnMut() -> bool,
) -> crate::service::DepgraphServiceResult<GitChangedSet> {
    use crate::{DepgraphResourceLimit, DepgraphServiceError, RepositoryRelativePath};

    let mut unique = BTreeSet::new();
    let mut bytes = 0usize;
    for (index, path) in paths.into_iter().enumerate() {
        if is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        // 重複入力によって検証の上限を迂回できないよう、重複排除前に数える。
        if index >= MAX_CHANGED_PATHS {
            return Err(DepgraphServiceError::resource_limit(
                DepgraphResourceLimit::ChangedPaths,
                MAX_CHANGED_PATHS as u64,
                None,
            ));
        }
        let path = path.as_ref();
        bytes = bytes.saturating_add(path.len());
        if bytes > MAX_GIT_OUTPUT_BYTES {
            return Err(DepgraphServiceError::resource_limit(
                DepgraphResourceLimit::InputBytes,
                MAX_GIT_OUTPUT_BYTES as u64,
                None,
            ));
        }
        unique.insert(RepositoryRelativePath::parse(path)?);
    }
    let mut changes = Vec::with_capacity(unique.len());
    for path in unique {
        if is_cancelled() {
            return Err(DepgraphServiceError::Cancelled);
        }
        changes.push(GitChange {
            status: "modified".to_owned(),
            similarity: None,
            old_path: None,
            new_path: Some(path.to_string()),
            sources: vec!["paths".to_owned()],
        });
    }
    Ok(GitChangedSet {
        requested_ref: String::new(),
        resolved_ref: String::new(),
        merge_base: String::new(),
        head: String::new(),
        repository_prefix: String::new(),
        changes,
    })
}

pub fn impact_changed_set(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    filters: ImpactFilters,
) -> Result<ChangedSetImpactResult> {
    impact_changed_set_cancellable(snapshot, changed_set, filters, || false)
}

pub(crate) fn impact_changed_set_cancellable(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    filters: ImpactFilters,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<ChangedSetImpactResult> {
    let mappings = map_changed_set_cancellable(snapshot, changed_set, &mut is_cancelled)?;
    impact_of_mappings_cancellable(snapshot, changed_set, mappings, filters, is_cancelled)
}

/// The impact of a changed set whose changes have these `mappings`.
pub(crate) fn impact_of_mappings_cancellable(
    snapshot: &GraphSnapshot,
    changed_set: &GitChangedSet,
    mappings: Vec<ChangedNodeMapping>,
    mut filters: ImpactFilters,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<ChangedSetImpactResult> {
    check_cancelled(&mut is_cancelled)?;
    check_snapshot_scan_limit(snapshot, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS)?;
    filters.sort_edge_kinds();
    let mut node_map = BTreeMap::new();
    for node in &snapshot.nodes {
        check_cancelled(&mut is_cancelled)?;
        node_map.insert(node.id.as_str(), node);
    }
    let mut edge_map = BTreeMap::new();
    for edge in &snapshot.edges {
        check_cancelled(&mut is_cancelled)?;
        edge_map.insert(edge.id.as_str(), edge);
    }
    let changed_ids = changed_node_ids_cancellable(&mappings, &mut is_cancelled)?;
    let mut changed_nodes = Vec::new();
    for id in &changed_ids {
        check_cancelled(&mut is_cancelled)?;
        if let Some(&node) = node_map.get(id.as_str()) {
            changed_nodes.push(node.clone());
        }
    }

    // Every changed node is a depth-0 BFS source, so one traversal yields the
    // distance from the nearest change instead of one traversal per change.
    let mut budget = TraversalBudget::unseeded();
    let mut seeds = BTreeSet::new();
    for node in &changed_nodes {
        check_cancelled(&mut is_cancelled)?;
        let Some(&snapshot_node) = node_map.get(node.id.as_str()) else {
            continue;
        };
        if !budget.admit_node(snapshot_node.id.as_str(), &filters) {
            break;
        }
        seeds.insert(snapshot_node.id.as_str());
    }
    let runtime_contexts =
        runtime_context_index_cancellable(snapshot, &filters, &mut is_cancelled)?;
    let reverse = adjacency_cancellable(
        snapshot,
        true,
        &filters,
        runtime_contexts.as_ref(),
        &mut is_cancelled,
    )?;
    let scoped = reverse_path_index_from_seeds(
        seeds.iter().copied(),
        &reverse,
        &filters,
        &mut budget,
        &mut is_cancelled,
    )?;
    let seeds_by_path = changed_path_seeds(&mappings, &seeds, &mut is_cancelled)?;
    let mut scoped_ids = BTreeSet::new();
    for &node_id in scoped.depths.keys() {
        check_cancelled(&mut is_cancelled)?;
        scoped_ids.insert(node_id);
    }
    let mut attribution = attribute_changed_paths_with_limit(
        &seeds_by_path,
        &scoped_ids,
        &reverse,
        &filters,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut is_cancelled,
    )?;

    preflight_path_materialization(&scoped, 0, &node_map, &mut is_cancelled)?;
    let evidence_filter = GraphQueryFilter {
        phases: filters.phases.clone(),
        profiles: filters.profiles.clone(),
        sessions: filters.sessions.clone(),
        environments: filters.environments.clone(),
    };
    let mut projection_edges = Vec::new();
    for &edge_id in scoped.successor.values() {
        check_cancelled(&mut is_cancelled)?;
        projection_edges.push(
            edge_map
                .get(edge_id)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("impact reverse path edge is unavailable"))?,
        );
    }
    let mut path_steps = PathStepMaterializer::new(
        snapshot,
        &evidence_filter,
        projection_edges.iter().copied(),
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut is_cancelled,
    )?;
    let mut impacts = Vec::new();
    for (&node_id, &depth) in &scoped.depths {
        check_cancelled(&mut is_cancelled)?;
        let Some(&node) = node_map.get(node_id) else {
            continue;
        };
        let mut dependency_path = Vec::with_capacity(depth);
        let mut current = node_id;
        while let Some(&edge_id) = scoped.successor.get(current) {
            check_cancelled(&mut is_cancelled)?;
            let edge = edge_map
                .get(edge_id)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("impact reverse path edge is unavailable"))?;
            dependency_path.push(path_steps.materialize(edge, &mut is_cancelled)?);
            current = edge.target.as_str();
        }
        impacts.push(ChangedSetImpactNode {
            node: node.clone(),
            depth,
            changed_node_id: current.to_owned(),
            changed_paths: attribution.remove(node_id).unwrap_or_default(),
            dependency_path,
        });
    }
    impacts.sort_by(|left, right| {
        left.depth
            .cmp(&right.depth)
            .then_with(|| left.node.id.cmp(&right.node.id))
    });

    let complete = budget.complete;
    let mut diagnostics = keyed_budget_diagnostics(budget);
    insert_unmapped_diagnostics(&mappings, &mut diagnostics, &mut is_cancelled)?;
    let diagnostics = finalize_diagnostics(diagnostics, &mut is_cancelled)?;
    let mut unmapped = Vec::new();
    for mapping in &mappings {
        check_cancelled(&mut is_cancelled)?;
        if !mapping.correlated_node_ids.is_empty() {
            continue;
        }
        let reason = if mapping.change.status == GIT_STATUS_DELETED {
            UNMAPPED_REASON_DELETED
        } else {
            UNMAPPED_REASON_NOT_IN_SNAPSHOT
        };
        unmapped.push(UnmappedChange {
            status: mapping.change.status.clone(),
            old_path: mapping.change.old_path.clone(),
            new_path: mapping.change.new_path.clone(),
            reason: reason.to_owned(),
        });
    }

    Ok(ChangedSetImpactResult {
        mode: CHANGED_SET_IMPACT_MODE.to_owned(),
        complete,
        filters,
        changed_set: changed_set.clone(),
        mappings,
        changed_nodes,
        unmapped,
        impacts,
        diagnostics,
    })
}

pub(crate) fn changed_node_ids_cancellable(
    mappings: &[ChangedNodeMapping],
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeSet<String>> {
    let mut changed_ids = BTreeSet::new();
    let mut changed_id_work = 0_usize;
    for mapping in mappings {
        for node_id in &mapping.correlated_node_ids {
            check_cancelled(is_cancelled)?;
            if changed_id_work >= MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS {
                return Err(ImpactChangedSetPreprocessingExhausted {
                    limit: crate::DepgraphResourceLimit::PreprocessingWorkItems,
                    maximum: MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
                }
                .into());
            }
            changed_id_work += 1;
            changed_ids.insert(node_id.clone());
        }
    }
    Ok(changed_ids)
}

/// The path a change is reported under: the post-change path when it exists.
fn changed_path_label(change: &GitChange) -> Option<&str> {
    change.new_path.as_deref().or(change.old_path.as_deref())
}

type KeyedDiagnostics = BTreeMap<(String, String), ImpactDiagnostic>;

fn keyed_budget_diagnostics(budget: TraversalBudget<'_>) -> KeyedDiagnostics {
    budget
        .diagnostics
        .into_values()
        .map(|diagnostic| {
            (
                (diagnostic.code.clone(), diagnostic.message.clone()),
                diagnostic,
            )
        })
        .collect()
}

fn insert_unmapped_diagnostics(
    mappings: &[ChangedNodeMapping],
    diagnostics: &mut KeyedDiagnostics,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    for mapping in mappings {
        check_cancelled(is_cancelled)?;
        if mapping.correlated_node_ids.is_empty() {
            let code = "changed_path_unmapped".to_owned();
            let message = format!(
                "changed path {} was not present in the selected snapshot",
                changed_path_label(&mapping.change).unwrap_or("unknown")
            );
            diagnostics.insert(
                (code.clone(), message.clone()),
                ImpactDiagnostic { code, message },
            );
        }
    }
    Ok(())
}

fn finalize_diagnostics(
    diagnostics: KeyedDiagnostics,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<ImpactDiagnostic>> {
    check_cancelled(is_cancelled)?;
    let mut finalized = Vec::with_capacity(diagnostics.len());
    for diagnostic in diagnostics.into_values() {
        check_cancelled(is_cancelled)?;
        finalized.push(diagnostic);
    }
    Ok(finalized)
}

/// Groups the admitted BFS sources by the changed path that mapped to them.
fn changed_path_seeds<'a>(
    mappings: &'a [ChangedNodeMapping],
    seeds: &BTreeSet<&str>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, BTreeSet<&'a str>>> {
    let mut seeds_by_path = BTreeMap::<&'a str, BTreeSet<&'a str>>::new();
    for mapping in mappings {
        let Some(path) = changed_path_label(&mapping.change) else {
            continue;
        };
        for node_id in &mapping.correlated_node_ids {
            check_cancelled(is_cancelled)?;
            if seeds.contains(node_id.as_str()) {
                seeds_by_path
                    .entry(path)
                    .or_default()
                    .insert(node_id.as_str());
            }
        }
    }
    Ok(seeds_by_path)
}

/// Lists, for every node in `scoped`, each changed path whose own reverse
/// traversal (with the same depth bound) reaches it. Traversal stays inside
/// `scoped`, the node set the shared multi-source BFS already admitted.
fn attribute_changed_paths_with_limit<'a>(
    seeds_by_path: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    scoped: &BTreeSet<&str>,
    reverse: &BTreeMap<&str, Vec<&'a EdgeRecord>>,
    filters: &ImpactFilters,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, Vec<String>>> {
    let mut work = ChangedPathAttributionWork::new(maximum_work);
    let mut reached = BTreeMap::<&'a str, BTreeSet<&'a str>>::new();
    for (&path, seeds) in seeds_by_path {
        let mut queue = VecDeque::new();
        let mut seen = BTreeSet::new();
        for &seed in seeds {
            work.step(is_cancelled)?;
            if scoped.contains(seed) && seen.insert(seed) {
                queue.push_back((seed, 0_usize));
            }
        }
        while let Some((node_id, depth)) = queue.pop_front() {
            work.step(is_cancelled)?;
            reached.entry(node_id).or_default().insert(path);
            if filters.depth.is_some_and(|limit| depth >= limit) {
                continue;
            }
            for edge in reverse.get(node_id).into_iter().flatten() {
                work.step(is_cancelled)?;
                if scoped.contains(edge.source.as_str()) && seen.insert(edge.source.as_str()) {
                    queue.push_back((edge.source.as_str(), depth + 1));
                }
            }
        }
    }
    let mut attribution = BTreeMap::new();
    for (node_id, paths) in reached {
        let mut materialized = Vec::with_capacity(paths.len());
        for path in paths {
            work.step(is_cancelled)?;
            materialized.push(path.to_owned());
        }
        attribution.insert(node_id, materialized);
    }
    Ok(attribution)
}

struct ChangedPathAttributionWork {
    used: usize,
    maximum: usize,
}

impl ChangedPathAttributionWork {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn step(&mut self, is_cancelled: &mut impl FnMut() -> bool) -> Result<()> {
        check_cancelled(is_cancelled)?;
        if self.used >= self.maximum {
            return Err(ImpactChangedPathAttributionExhausted {
                limit: crate::DepgraphResourceLimit::PreprocessingWorkItems,
                maximum: self.maximum,
            }
            .into());
        }
        self.used += 1;
        Ok(())
    }
}

/// 削除前のグラフでも通常の impact と同じ辺の選択・順序を使う。
pub(crate) fn reverse_impact_adjacency<'a>(
    snapshot: &'a GraphSnapshot,
    filters: &ImpactFilters,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, Vec<&'a EdgeRecord>>> {
    let mut filters = filters.clone();
    filters.sort_edge_kinds();
    let contexts = runtime_context_index_cancellable(snapshot, &filters, is_cancelled)?;
    adjacency_cancellable(snapshot, true, &filters, contexts.as_ref(), is_cancelled)
}

/// Orders every snapshot edge that passes the filters into one adjacency,
/// whatever node the request selected. The work grows with the snapshot, so
/// it counts against the fixed [`MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS`] ceiling,
/// as the path-step scans do (Issue #620), not against the request work
/// budget.
fn adjacency_cancellable<'a>(
    snapshot: &'a GraphSnapshot,
    reverse: bool,
    filters: &ImpactFilters,
    runtime_contexts: Option<&BTreeMap<String, RuntimeEdgeContext>>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, Vec<&'a EdgeRecord>>> {
    adjacency_with_limit(
        snapshot,
        reverse,
        filters,
        runtime_contexts,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        is_cancelled,
    )
}

fn adjacency_with_limit<'a>(
    snapshot: &'a GraphSnapshot,
    reverse: bool,
    filters: &ImpactFilters,
    runtime_contexts: Option<&BTreeMap<String, RuntimeEdgeContext>>,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<&'a str, Vec<&'a EdgeRecord>>> {
    let mut work = ImpactAdjacencyWork::new(maximum_work);
    let mut ordered = BTreeMap::<&'a str, BTreeMap<(&'a str, &'a str), &'a EdgeRecord>>::new();
    for edge in &snapshot.edges {
        work.step(is_cancelled)?;
        #[cfg(test)]
        IMPACT_ADJACENCY_EDGE_SCANS.fetch_add(1, Ordering::Relaxed);
        if !filters.matches(edge, runtime_contexts) {
            continue;
        }
        work.step(is_cancelled)?;
        let key = if reverse {
            edge.target.as_str()
        } else {
            edge.source.as_str()
        };
        let next = if reverse {
            edge.source.as_str()
        } else {
            edge.target.as_str()
        };
        ordered
            .entry(key)
            .or_default()
            .insert((next, edge.id.as_str()), edge);
        #[cfg(test)]
        IMPACT_ADJACENCY_INSERT_VISITS.fetch_add(1, Ordering::Relaxed);
    }
    let mut adjacency = BTreeMap::new();
    for (source, edges) in ordered {
        let mut materialized = Vec::with_capacity(edges.len());
        for edge in edges.into_values() {
            work.step(is_cancelled)?;
            materialized.push(edge);
            #[cfg(test)]
            IMPACT_ADJACENCY_MATERIALIZATION_VISITS.fetch_add(1, Ordering::Relaxed);
        }
        adjacency.insert(source, materialized);
    }
    Ok(adjacency)
}

struct ImpactAdjacencyWork {
    used: usize,
    maximum: usize,
}

impl ImpactAdjacencyWork {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn step(&mut self, is_cancelled: &mut impl FnMut() -> bool) -> Result<()> {
        check_cancelled(is_cancelled)?;
        if self.used >= self.maximum {
            return Err(ImpactAdjacencyPreprocessingExhausted {
                limit: crate::DepgraphResourceLimit::PreprocessingWorkItems,
                maximum: self.maximum,
            }
            .into());
        }
        self.used += 1;
        #[cfg(test)]
        IMPACT_ADJACENCY_WORK_ITEMS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
static IMPACT_ADJACENCY_WORK_ITEMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static IMPACT_ADJACENCY_EDGE_SCANS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static IMPACT_ADJACENCY_INSERT_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static IMPACT_ADJACENCY_MATERIALIZATION_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Indexes the runtime context of every runtime edge from every evidence
/// record of the snapshot. Like the adjacency, the work grows with the
/// snapshot, so it counts against the fixed
/// [`MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS`] ceiling.
fn runtime_context_index_cancellable(
    snapshot: &GraphSnapshot,
    filters: &ImpactFilters,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Option<BTreeMap<String, RuntimeEdgeContext>>> {
    runtime_context_index_with_limit(
        snapshot,
        filters,
        MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
        is_cancelled,
    )
}

fn runtime_context_index_with_limit(
    snapshot: &GraphSnapshot,
    filters: &ImpactFilters,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Option<BTreeMap<String, RuntimeEdgeContext>>> {
    if !filters.needs_runtime_context()
        || (!filters.phases.is_empty()
            && filters
                .phases
                .binary_search_by(|phase| phase.as_str().cmp("runtime"))
                .is_err())
    {
        return Ok(None);
    }
    #[cfg(test)]
    RUNTIME_CONTEXT_INDEX_BUILDS.fetch_add(1, Ordering::Relaxed);

    let mut work = RuntimeContextWorkBudget::new(maximum_work);
    let mut accumulators = BTreeMap::<String, RuntimeContextAccumulator>::new();
    for evidence in &snapshot.evidence {
        work.step(is_cancelled)?;
        #[cfg(test)]
        RUNTIME_CONTEXT_EVIDENCE_VISITS.fetch_add(1, Ordering::Relaxed);
        if evidence.owner_type != "edge" || evidence.kind != "runtime" {
            continue;
        }
        if !accumulators.contains_key(&evidence.owner_id) {
            work.step(is_cancelled)?;
            accumulators.insert(
                evidence.owner_id.clone(),
                RuntimeContextAccumulator::default(),
            );
        }
        let accumulator = accumulators
            .get_mut(&evidence.owner_id)
            .expect("runtime context accumulator was inserted");
        insert_runtime_string(
            &mut accumulator.session_ids,
            evidence.properties.get("session_id"),
            &mut work,
            is_cancelled,
        )?;
        insert_runtime_string(
            &mut accumulator.source_session_ids,
            evidence.properties.get("source_session_id"),
            &mut work,
            is_cancelled,
        )?;
        if let Some(environment) = evidence.properties.get("environment") {
            insert_runtime_string(
                &mut accumulator.environment_names,
                environment.get("name"),
                &mut work,
                is_cancelled,
            )?;
            insert_runtime_string(
                &mut accumulator.runtimes,
                environment.get("runtime"),
                &mut work,
                is_cancelled,
            )?;
            insert_runtime_string(
                &mut accumulator.regions,
                environment.get("region"),
                &mut work,
                is_cancelled,
            )?;
        }
        accumulator.observation_count = accumulator.observation_count.saturating_add(
            evidence
                .properties
                .get("count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        );
        update_runtime_min(
            &mut accumulator.first_observed_at,
            evidence
                .properties
                .get("first_observed_at")
                .and_then(serde_json::Value::as_str),
            &mut work,
            is_cancelled,
        )?;
        update_runtime_max(
            &mut accumulator.last_observed_at,
            evidence
                .properties
                .get("last_observed_at")
                .and_then(serde_json::Value::as_str),
            &mut work,
            is_cancelled,
        )?;
    }
    let mut contexts = BTreeMap::new();
    for (edge_id, accumulator) in accumulators {
        work.step(is_cancelled)?;
        contexts.insert(
            edge_id,
            RuntimeEdgeContext {
                session_ids: materialize_runtime_values(
                    accumulator.session_ids,
                    &mut work,
                    is_cancelled,
                )?,
                source_session_ids: materialize_runtime_values(
                    accumulator.source_session_ids,
                    &mut work,
                    is_cancelled,
                )?,
                environment_names: materialize_runtime_values(
                    accumulator.environment_names,
                    &mut work,
                    is_cancelled,
                )?,
                runtimes: materialize_runtime_values(
                    accumulator.runtimes,
                    &mut work,
                    is_cancelled,
                )?,
                regions: materialize_runtime_values(accumulator.regions, &mut work, is_cancelled)?,
                observation_count: accumulator.observation_count,
                first_observed_at: accumulator.first_observed_at,
                last_observed_at: accumulator.last_observed_at,
            },
        );
    }
    check_cancelled(is_cancelled)?;
    Ok(Some(contexts))
}

#[derive(Default)]
struct RuntimeContextAccumulator {
    session_ids: BTreeSet<String>,
    source_session_ids: BTreeSet<String>,
    environment_names: BTreeSet<String>,
    runtimes: BTreeSet<String>,
    regions: BTreeSet<String>,
    observation_count: u64,
    first_observed_at: Option<String>,
    last_observed_at: Option<String>,
}

struct RuntimeContextWorkBudget {
    used: usize,
    maximum: usize,
}

impl RuntimeContextWorkBudget {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn step(&mut self, is_cancelled: &mut impl FnMut() -> bool) -> Result<()> {
        check_cancelled(is_cancelled)?;
        if self.used >= self.maximum {
            return Err(ImpactRuntimeContextIndexExhausted {
                limit: crate::DepgraphResourceLimit::PreprocessingWorkItems,
                maximum: self.maximum,
            }
            .into());
        }
        self.used += 1;
        #[cfg(test)]
        RUNTIME_CONTEXT_WORK_ITEMS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn insert_runtime_string(
    output: &mut BTreeSet<String>,
    value: Option<&serde_json::Value>,
    work: &mut RuntimeContextWorkBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    if let Some(value) = value.and_then(serde_json::Value::as_str)
        && !output.contains(value)
    {
        work.step(is_cancelled)?;
        output.insert(value.to_owned());
    }
    Ok(())
}

fn update_runtime_min(
    current: &mut Option<String>,
    value: Option<&str>,
    work: &mut RuntimeContextWorkBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    if let Some(value) = value
        && current.as_deref().is_none_or(|current| value < current)
    {
        work.step(is_cancelled)?;
        *current = Some(value.to_owned());
    }
    Ok(())
}

fn update_runtime_max(
    current: &mut Option<String>,
    value: Option<&str>,
    work: &mut RuntimeContextWorkBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    if let Some(value) = value
        && current.as_deref().is_none_or(|current| value > current)
    {
        work.step(is_cancelled)?;
        *current = Some(value.to_owned());
    }
    Ok(())
}

fn materialize_runtime_values(
    values: BTreeSet<String>,
    work: &mut RuntimeContextWorkBudget,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<String>> {
    let mut materialized = Vec::with_capacity(values.len());
    for value in values {
        work.step(is_cancelled)?;
        materialized.push(value);
        #[cfg(test)]
        RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS.fetch_add(1, Ordering::Relaxed);
    }
    Ok(materialized)
}

#[cfg(test)]
static RUNTIME_CONTEXT_INDEX_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static RUNTIME_CONTEXT_EVIDENCE_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static RUNTIME_CONTEXT_WORK_ITEMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn shortest_path_to_changed<'a>(
    root_id: &'a str,
    changed_ids: &BTreeSet<String>,
    adjacency: &BTreeMap<&'a str, Vec<&'a EdgeRecord>>,
    edge_map: &BTreeMap<&'a str, &'a EdgeRecord>,
    filters: &ImpactFilters,
    budget: &mut TraversalBudget<'a>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Option<Vec<&'a EdgeRecord>>> {
    if changed_ids.is_empty() {
        return Ok(None);
    }
    let mut queue = VecDeque::from([root_id]);
    let mut seen = BTreeSet::from([root_id]);
    let mut predecessor = BTreeMap::<&'a str, &'a str>::new();
    let mut found = None;
    'search: while let Some(node_id) = queue.pop_front() {
        check_cancelled(is_cancelled)?;
        for &edge in adjacency.get(node_id).into_iter().flatten() {
            check_cancelled(is_cancelled)?;
            if !budget.admit_edge(edge, filters) {
                break 'search;
            }
            if !seen.contains(edge.target.as_str())
                && !budget.admit_node(edge.target.as_str(), filters)
            {
                break 'search;
            }
            if seen.insert(edge.target.as_str()) {
                predecessor.insert(edge.target.as_str(), edge.id.as_str());
                if changed_ids.contains(&edge.target) {
                    found = Some(edge.target.as_str());
                    break 'search;
                }
                queue.push_back(edge.target.as_str());
            }
        }
    }
    let Some(mut current) = found else {
        return Ok(None);
    };
    let mut reversed = Vec::new();
    while current != root_id {
        check_cancelled(is_cancelled)?;
        if reversed.len() >= MAX_DEPENDENCY_PATH_STEPS {
            return Err(ImpactPathMaterializationExhausted {
                limit: crate::DepgraphResourceLimit::ImpactPathSteps,
                maximum: MAX_DEPENDENCY_PATH_STEPS,
            }
            .into());
        }
        let Some(&edge_id) = predecessor.get(current) else {
            return Ok(None);
        };
        let Some(&edge) = edge_map.get(edge_id) else {
            return Ok(None);
        };
        reversed.push(edge);
        current = edge.source.as_str();
    }
    reversed.reverse();
    Ok(Some(reversed))
}

struct ReversePathIndex<'a> {
    successor: BTreeMap<&'a str, &'a str>,
    depths: BTreeMap<&'a str, usize>,
}

fn reverse_path_index<'a>(
    root_id: &'a str,
    adjacency: &BTreeMap<&'a str, Vec<&'a EdgeRecord>>,
    filters: &ImpactFilters,
    budget: &mut TraversalBudget<'a>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<ReversePathIndex<'a>> {
    reverse_path_index_from_seeds([root_id], adjacency, filters, budget, is_cancelled)
}

/// Multi-source reverse BFS: every seed starts at depth 0, so each reached
/// node records the distance to, and a successor chain toward, its nearest
/// seed. Seeds must already be admitted to `budget`.
fn reverse_path_index_from_seeds<'a>(
    seeds: impl IntoIterator<Item = &'a str>,
    adjacency: &BTreeMap<&'a str, Vec<&'a EdgeRecord>>,
    filters: &ImpactFilters,
    budget: &mut TraversalBudget<'a>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<ReversePathIndex<'a>> {
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    let mut successor = BTreeMap::<&'a str, &'a str>::new();
    let mut depths = BTreeMap::new();
    for seed in seeds {
        if seen.insert(seed) {
            depths.insert(seed, 0_usize);
            queue.push_back((seed, 0_usize));
        }
    }
    'search: while let Some((node_id, depth)) = queue.pop_front() {
        check_cancelled(is_cancelled)?;
        if filters.depth.is_some_and(|limit| depth >= limit) {
            continue;
        }
        for &edge in adjacency.get(node_id).into_iter().flatten() {
            check_cancelled(is_cancelled)?;
            if !budget.admit_edge(edge, filters) {
                break 'search;
            }
            if !seen.contains(edge.source.as_str())
                && !budget.admit_node(edge.source.as_str(), filters)
            {
                break 'search;
            }
            if seen.insert(edge.source.as_str()) {
                successor.insert(edge.source.as_str(), edge.id.as_str());
                depths.insert(edge.source.as_str(), depth + 1);
                queue.push_back((edge.source.as_str(), depth + 1));
            }
        }
    }

    check_cancelled(is_cancelled)?;
    Ok(ReversePathIndex { successor, depths })
}

fn preflight_path_materialization(
    paths: &ReversePathIndex<'_>,
    suffix_length: usize,
    nodes: &BTreeMap<&str, &NodeRecord>,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<()> {
    let mut cumulative_steps = 0_usize;
    for (node_id, depth) in &paths.depths {
        check_cancelled(is_cancelled)?;
        if !nodes.contains_key(node_id) {
            continue;
        }
        let per_path = ImpactPathMaterializationExhausted {
            limit: crate::DepgraphResourceLimit::ImpactPathSteps,
            maximum: MAX_DEPENDENCY_PATH_STEPS,
        };
        let path_steps = depth.checked_add(suffix_length).ok_or(per_path)?;
        if path_steps > MAX_DEPENDENCY_PATH_STEPS {
            return Err(ImpactPathMaterializationExhausted {
                limit: crate::DepgraphResourceLimit::ImpactPathSteps,
                maximum: MAX_DEPENDENCY_PATH_STEPS,
            }
            .into());
        }
        let cumulative = || ImpactPathMaterializationExhausted {
            limit: crate::DepgraphResourceLimit::ImpactPathSteps,
            maximum: MAX_IMPACT_MATERIALIZED_PATH_STEPS,
        };
        cumulative_steps = cumulative_steps
            .checked_add(path_steps)
            .ok_or_else(cumulative)?;
        if cumulative_steps > MAX_IMPACT_MATERIALIZED_PATH_STEPS {
            return Err(cumulative().into());
        }
    }
    check_cancelled(is_cancelled)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(unix)]
    use std::time::Instant;
    use std::{fs, sync::Mutex};

    use depgraph_store::{
        CoverageRecord, EdgeRecord, EvidenceRecord, GraphSnapshot, NodeRecord, ScanRecord,
        SiteRecord,
    };
    use serde_json::json;

    use super::*;

    static IMPACT_PREPROCESSING_TEST_LOCK: Mutex<()> = Mutex::new(());
    static CHANGED_SET_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset_changed_set_counters() {
        for counter in [
            &PATH_NODE_INDEX_NODE_VISITS,
            &PATH_NODE_INDEX_EVIDENCE_VISITS,
            &PATH_NODE_INDEX_SITE_VISITS,
            &PATH_NODE_INDEX_EDGE_VISITS,
            &CHANGED_NODE_ID_COPY_VISITS,
            &CHANGED_CORRELATED_ID_MATERIALIZATION_VISITS,
            &CHANGED_SOURCE_MATERIALIZATION_VISITS,
            &CHANGED_SET_WORK_ITEMS,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    pub(crate) fn run_git(root: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn reads_committed_rename_dirty_worktree_and_untracked_paths() -> Result<()> {
        let root = tempfile::tempdir()?;
        run_git(root.path(), &["init", "--quiet"]);
        run_git(
            root.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        run_git(root.path(), &["config", "user.name", "Test"]);
        fs::create_dir(root.path().join("src"))?;
        fs::write(root.path().join("src/old.rs"), "pub fn value() {}\n")?;
        run_git(root.path(), &["add", "src/old.rs"]);
        run_git(root.path(), &["commit", "--quiet", "-m", "base"]);
        let base = run_git(root.path(), &["rev-parse", "HEAD"]);
        run_git(root.path(), &["mv", "src/old.rs", "src/new.rs"]);
        run_git(root.path(), &["commit", "--quiet", "-m", "rename"]);
        fs::write(
            root.path().join("src/new.rs"),
            "pub fn value() { println!(\"dirty\"); }\n",
        )?;
        fs::write(root.path().join("src/untracked.rs"), "pub fn new() {}\n")?;

        let first = read_git_changed_set(root.path(), &base)?;
        let second = read_git_changed_set(root.path(), &base)?;
        assert_eq!(first, second);
        assert!(first.changes.iter().any(|change| {
            change.status == "renamed"
                && change.old_path.as_deref() == Some("src/old.rs")
                && change.new_path.as_deref() == Some("src/new.rs")
                && change.sources == ["committed"]
        }));
        assert!(first.changes.iter().any(|change| {
            change.status == "modified"
                && change.new_path.as_deref() == Some("src/new.rs")
                && change.sources == ["worktree"]
        }));
        assert!(first.changes.iter().any(|change| {
            change.status == "untracked" && change.new_path.as_deref() == Some("src/untracked.rs")
        }));
        let nested = read_git_changed_set(&root.path().join("src"), &base)?;
        assert_eq!(nested.repository_prefix, "src/");
        assert!(nested.changes.iter().any(|change| {
            change.status == "renamed"
                && change.old_path.as_deref() == Some("old.rs")
                && change.new_path.as_deref() == Some("new.rs")
        }));
        Ok(())
    }

    #[test]
    fn changed_ref_is_a_comparison_base_and_head_is_the_audited_commit() -> Result<()> {
        let root = tempfile::tempdir()?;
        run_git(root.path(), &["init", "--quiet"]);
        run_git(
            root.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        run_git(root.path(), &["config", "user.name", "Test"]);
        fs::write(root.path().join("base.rs"), "pub fn base() {}\n")?;
        run_git(root.path(), &["add", "base.rs"]);
        run_git(root.path(), &["commit", "--quiet", "-m", "base"]);
        let base = run_git(root.path(), &["rev-parse", "HEAD"]);
        let original_branch = run_git(root.path(), &["branch", "--show-current"]);

        run_git(root.path(), &["checkout", "--quiet", "-b", "side"]);
        fs::write(root.path().join("side.rs"), "pub fn side() {}\n")?;
        run_git(root.path(), &["add", "side.rs"]);
        run_git(root.path(), &["commit", "--quiet", "-m", "side"]);
        let side = run_git(root.path(), &["rev-parse", "HEAD"]);

        run_git(root.path(), &["checkout", "--quiet", &original_branch]);
        fs::write(root.path().join("head.rs"), "pub fn head() {}\n")?;
        run_git(root.path(), &["add", "head.rs"]);
        run_git(root.path(), &["commit", "--quiet", "-m", "head"]);
        let head = run_git(root.path(), &["rev-parse", "HEAD"]);

        let changed_set = read_git_changed_set(root.path(), &side)?;
        assert_eq!(changed_set.resolved_ref, side);
        assert_eq!(changed_set.merge_base, base);
        assert_eq!(changed_set.head, head);
        assert!(changed_set.changes.iter().any(|change| {
            change.status == "added"
                && change.new_path.as_deref() == Some("head.rs")
                && change.sources == ["committed"]
        }));
        assert!(!changed_set.changes.iter().any(|change| {
            change.old_path.as_deref() == Some("side.rs")
                || change.new_path.as_deref() == Some("side.rs")
        }));
        Ok(())
    }

    #[test]
    fn churn_path_filters_ignore_trailing_separators() -> Result<()> {
        assert_eq!(
            normalize_git_path("src/".trim_end_matches('/'))?,
            normalize_git_path("src")?
        );
        assert!(path_matches_filter("src/lib.rs", "src"));
        Ok(())
    }

    #[test]
    fn changed_path_parsing_enforces_one_cumulative_distinct_key_limit() -> Result<()> {
        let mut changes = BTreeMap::new();
        let mut never_cancelled = || false;
        parse_name_status_into(
            b"M\0src/a.rs\0M\0src/b.rs\0",
            "committed",
            "",
            &mut changes,
            2,
            &mut never_cancelled,
        )?;
        assert_eq!(changes.len(), 2, "the exact distinct-key limit succeeds");

        parse_name_status_into(
            b"M\0src/a.rs\0",
            "worktree",
            "",
            &mut changes,
            2,
            &mut never_cancelled,
        )?;
        assert_eq!(
            changes.len(),
            2,
            "a duplicate key does not consume capacity"
        );
        let duplicate_key = GitChangeKey {
            status: "modified".to_owned(),
            similarity: None,
            old_path: None,
            new_path: Some("src/a.rs".to_owned()),
        };
        assert_eq!(
            changes
                .get(&duplicate_key)
                .expect("duplicate key is retained")
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["committed", "worktree"]
        );

        let error =
            parse_untracked_paths_into(b"src/c.rs\0", "", &mut changes, 2, &mut never_cancelled)
                .expect_err("the next distinct key must fail before map insertion");
        assert!(is_resource_exhausted(&error));
        assert_eq!(
            changes.len(),
            2,
            "the over-limit untracked key was never inserted"
        );
        assert!(changes.keys().all(|key| {
            key.old_path.as_deref() != Some("src/c.rs")
                && key.new_path.as_deref() != Some("src/c.rs")
        }));
        Ok(())
    }

    #[test]
    fn changed_path_parser_observes_cancellation_before_the_next_entry() {
        let mut changes = BTreeMap::new();
        let mut checks = 0_usize;
        let error = parse_name_status_into(
            b"M\0src/a.rs\0M\0src/b.rs\0",
            "committed",
            "",
            &mut changes,
            2,
            &mut || {
                checks += 1;
                checks >= 2
            },
        )
        .expect_err("cancellation during parsing must return no changed set");
        assert!(!is_resource_exhausted(&error));
        assert_eq!(changes.len(), 1);
        assert!(changes.keys().all(|key| {
            key.old_path.as_deref() != Some("src/b.rs")
                && key.new_path.as_deref() != Some("src/b.rs")
        }));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_child_output_overflow_kills_reaps_and_joins_promptly() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let pid_path = temporary.path().join("overflow-helper.pid");
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(
                "echo $$ > \"$1\"; while :; do printf 'Bearer review-secret /Users/private/repository '; done >&2",
            )
            .arg("depgraph-overflow-helper")
            .arg(&pid_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let started = Instant::now();
        let error = run_bounded_child_cancellable(command, None, 64, &mut || false)
            .expect_err("unbounded helper output must fail closed");
        assert!(is_resource_exhausted(&error));
        assert_eq!(
            error.to_string(),
            "impact changed-set preprocessing exceeded its service bound"
        );
        assert_eq!(
            resource_limit(&error),
            Some((crate::DepgraphResourceLimit::InputBytes, 64))
        );
        for forbidden in ["Bearer", "review-secret", "/Users/private"] {
            assert!(!error.to_string().contains(forbidden));
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "overflow supervision did not terminate promptly"
        );

        let pid = fs::read_to_string(&pid_path)?.trim().to_owned();
        let process_still_exists = Command::new("kill")
            .args(["-0", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        assert!(
            !process_still_exists,
            "overflow helper {pid} was not killed and reaped"
        );
        Ok(())
    }

    pub(crate) fn node(id: &str, kind: &str, path: Option<&str>) -> NodeRecord {
        let language = match kind {
            "package_instance" | "type" => "rust",
            "symbol" => "go",
            _ => "web",
        };
        NodeRecord {
            id: id.to_owned(),
            kind: kind.to_owned(),
            locator: format!("{kind}:{id}"),
            display_name: id.to_owned(),
            properties: path.map_or_else(
                || json!({"language": language}),
                |path| json!({"language": language, "path": path}),
            ),
        }
    }

    pub(crate) fn edge(id: &str, source: &str, target: &str, profile: &str) -> EdgeRecord {
        EdgeRecord {
            id: id.to_owned(),
            site_id: None,
            source: source.to_owned(),
            target: target.to_owned(),
            kind: "depends_on".to_owned(),
            phase: "semantic".to_owned(),
            environment: "server".to_owned(),
            profile_id: profile.to_owned(),
            resolution_status: "resolved".to_owned(),
            precision: "exact".to_owned(),
            condition: json!({"op":"eq","key":"runtime","value":"server"}),
            generated: false,
        }
    }

    pub(crate) fn graph() -> GraphSnapshot {
        let edges = vec![
            edge("e-package-file", "package", "file", "prod"),
            edge("e-symbol-file", "symbol", "file", "prod"),
            edge("e-route-symbol", "route", "symbol", "prod"),
            edge("e-type-route", "type", "route", "prod"),
            edge("e-dev-file", "dev", "file", "dev"),
        ];
        let evidence = edges
            .iter()
            .enumerate()
            .map(|(ordinal, edge)| EvidenceRecord {
                owner_type: "edge".to_owned(),
                owner_id: edge.id.clone(),
                ordinal: ordinal as i64,
                kind: "semantic".to_owned(),
                extractor: "fixture".to_owned(),
                extractor_version: "1".to_owned(),
                path: match edge.id.as_str() {
                    "e-route-symbol" => "src/route.ts".to_owned(),
                    "e-type-route" => "src/type.ts".to_owned(),
                    _ => "src/new.ts".to_owned(),
                },
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
                detail: Some("fixture evidence".to_owned()),
                properties: json!({}),
            })
            .collect();
        GraphSnapshot {
            scan: ScanRecord {
                id: "scan".to_owned(),
                root: ".".to_owned(),
                status: "completed".to_owned(),
                strict: false,
                started_at: String::new(),
                completed_at: None,
                project_code_executed: false,
                error: None,
                parent_snapshot_id: None,
                source_revision: None,
                health_policy_config_digest: None,
                health_analyzer_version: None,
                health_finding_contract_version: None,
            },
            profiles: Vec::new(),
            nodes: vec![
                node("file", "file", Some("src/new.ts")),
                node("symbol", "symbol", None),
                node("route", "route", Some("src/route.ts")),
                node("package", "package_instance", None),
                node("type", "type", Some("src/type.ts")),
                node("dev", "symbol", None),
            ],
            sites: Vec::new(),
            edges,
            evidence,
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: Default::default(),
            analysis_dependency_coverage: None,
        }
    }

    fn rename_set() -> GitChangedSet {
        GitChangedSet {
            requested_ref: "main".to_owned(),
            resolved_ref: "a".repeat(40),
            merge_base: "a".repeat(40),
            head: "b".repeat(40),
            repository_prefix: String::new(),
            changes: vec![GitChange {
                status: "renamed".to_owned(),
                similarity: Some(100),
                old_path: Some("src/old.ts".to_owned()),
                new_path: Some("src/new.ts".to_owned()),
                sources: vec!["committed".to_owned()],
            }],
        }
    }

    fn changed_set_evidence(owner_type: &str, owner_id: &str, path: &str) -> EvidenceRecord {
        EvidenceRecord {
            owner_type: owner_type.to_owned(),
            owner_id: owner_id.to_owned(),
            ordinal: 0,
            kind: "semantic".to_owned(),
            extractor: "fixture".to_owned(),
            extractor_version: "1".to_owned(),
            path: path.to_owned(),
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
            detail: None,
            properties: json!({}),
        }
    }

    fn changed_set_site(id: &str, source: &str, target: &str) -> SiteRecord {
        serde_json::from_value(json!({
            "id": id,
            "source": source,
            "kind": "import",
            "specifier": "fixture:dependency",
            "resolution_status": "resolved",
            "target_ids": [target],
            "profile_id": "fixture:profile",
            "condition": {"op":"all","conditions":[]},
            "precision": "exact"
        }))
        .expect("valid changed-set site")
    }

    /// Adds records whose paths are not in the changed set. They must be
    /// scanned (and remain cancellable) without consuming work budget.
    fn add_unrelated_changed_set_records(snapshot: &mut GraphSnapshot, count: usize) {
        for index in 0..count {
            let node_id = format!("unrelated:{index:05}");
            let path = format!("src/unrelated/{index:05}.rs");
            snapshot.nodes.push(node(&node_id, "file", Some(&path)));
            let site_id = format!("unrelated-site:{index:05}");
            snapshot
                .sites
                .push(changed_set_site(&site_id, &node_id, &node_id));
            let edge_id = format!("unrelated-edge:{index:05}");
            let mut unrelated_edge = edge(&edge_id, &node_id, &node_id, "fixture:profile");
            unrelated_edge.kind = "contains".to_owned();
            snapshot.edges.push(unrelated_edge);
            for (owner_type, owner_id) in [
                ("node", node_id.as_str()),
                ("site", site_id.as_str()),
                ("edge", edge_id.as_str()),
            ] {
                snapshot
                    .evidence
                    .push(changed_set_evidence(owner_type, owner_id, &path));
            }
        }
    }

    fn changed_set_fixture_ordinal(id: &str) -> usize {
        id.rsplit(':')
            .next()
            .and_then(|ordinal| ordinal.parse().ok())
            .expect("fixture IDs end with an ordinal")
    }

    fn hostile_changed_set_fixture() -> (GraphSnapshot, GitChangedSet, usize) {
        let node_count = 32_usize;
        let node_evidence_count = 8_usize;
        let site_count = 8_usize;
        let edge_count = 8_usize;
        let source_count = 8_usize;
        let mut snapshot = graph();
        snapshot.nodes = (0..node_count)
            .map(|index| node(&format!("shared:{index:02}"), "file", Some("src/shared.rs")))
            .collect();
        snapshot.sites = (0..site_count)
            .map(|index| {
                changed_set_site(
                    &format!("site:{index:02}"),
                    &format!("shared:{:02}", index % node_count),
                    &format!("shared:{:02}", (index + 1) % node_count),
                )
            })
            .collect();
        snapshot.edges = (0..edge_count)
            .map(|index| {
                let mut edge = edge(
                    &format!("edge:{index:02}"),
                    &format!("shared:{:02}", index % node_count),
                    &format!("shared:{:02}", (index + 1) % node_count),
                    "fixture:profile",
                );
                if index % 2 == 0 {
                    edge.kind = "contains".to_owned();
                }
                edge
            })
            .collect();
        let containment_edge_count = edge_count.div_ceil(2);
        snapshot.evidence = (0..node_evidence_count)
            .map(|index| {
                changed_set_evidence("node", &format!("shared:{index:02}"), "src/shared.rs")
            })
            .chain((0..site_count).map(|index| {
                changed_set_evidence("site", &format!("site:{index:02}"), "src/shared.rs")
            }))
            .chain((0..edge_count).map(|index| {
                changed_set_evidence("edge", &format!("edge:{index:02}"), "src/shared.rs")
            }))
            .collect();
        add_unrelated_changed_set_records(&mut snapshot, 64);
        // Interleave related and unrelated records so cancellation is polled
        // between matched records in every scan.
        snapshot
            .nodes
            .sort_by_key(|node| changed_set_fixture_ordinal(&node.id));
        snapshot
            .sites
            .sort_by_key(|site| changed_set_fixture_ordinal(&site.id));
        snapshot
            .edges
            .sort_by_key(|edge| changed_set_fixture_ordinal(&edge.id));
        snapshot
            .evidence
            .sort_by_key(|evidence| changed_set_fixture_ordinal(&evidence.owner_id));
        let changed_set = GitChangedSet {
            requested_ref: "main".to_owned(),
            resolved_ref: "a".repeat(40),
            merge_base: "a".repeat(40),
            head: "b".repeat(40),
            repository_prefix: String::new(),
            changes: vec![GitChange {
                status: "modified".to_owned(),
                similarity: None,
                old_path: Some("src/shared.rs".to_owned()),
                new_path: Some("src/shared.rs".to_owned()),
                sources: (0..source_count)
                    .map(|index| format!("source-{index}"))
                    .collect(),
            }],
        };
        let calculated_work = 2
            + node_count
            + node_evidence_count
            + site_count * 2
            + edge_count * 2
            + containment_edge_count
            + 1
            + node_count * 2 * 2
            + node_count
            + source_count;
        (snapshot, changed_set, calculated_work)
    }

    #[test]
    fn warm_query_cache_keys_are_snapshot_selector_and_filter_scoped() -> Result<()> {
        let filters = ImpactFilters::new(None, vec![], vec![], 20, 30)?;
        let first = impact_query_cache_key("snapshot:one", "path:src/new.ts", &filters);
        assert_eq!(
            first,
            impact_query_cache_key("snapshot:one", "path:src/new.ts", &filters)
        );
        assert_ne!(
            first,
            impact_query_cache_key("snapshot:two", "path:src/new.ts", &filters)
        );
        assert_ne!(
            first,
            impact_query_cache_key("snapshot:one", "path:src/other.ts", &filters)
        );
        assert_ne!(
            first,
            impact_query_cache_key(
                "snapshot:one",
                "path:src/new.ts",
                &ImpactFilters::new(Some(1), vec![], vec![], 20, 30)?,
            )
        );
        Ok(())
    }

    #[test]
    fn rename_maps_old_and_new_paths_to_one_correlated_identity() {
        let _guard = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        let mappings = map_changed_set(&graph(), &rename_set()).expect("changed paths map");
        assert!(mappings[0].old_node_ids.is_empty());
        assert_eq!(
            mappings[0].new_node_ids,
            ["dev", "file", "package", "symbol"]
        );
        assert_eq!(
            mappings[0].correlated_node_ids,
            ["dev", "file", "package", "symbol"]
        );
    }

    #[test]
    fn changed_set_preprocessing_is_exactly_bounded_and_cancellable_in_each_nested_loop() {
        let _guard = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        let (snapshot, changed_set, calculated_work) = hostile_changed_set_fixture();

        reset_changed_set_counters();
        let mappings =
            map_changed_set_with_limit(&snapshot, &changed_set, calculated_work, &mut || false)
                .expect("the exact calculated changed-set work bound must succeed");
        assert_eq!(
            CHANGED_SET_WORK_ITEMS.load(Ordering::Relaxed),
            calculated_work
        );
        assert_eq!(mappings.len(), 1);
        assert_eq!(
            mappings[0].old_node_ids.len(),
            snapshot
                .nodes
                .iter()
                .filter(|node| node.id.starts_with("shared:"))
                .count()
        );
        assert_eq!(mappings[0].new_node_ids, mappings[0].old_node_ids);
        assert_eq!(
            mappings[0].correlated_node_ids, mappings[0].old_node_ids,
            "correlated IDs remain sorted and deduplicated"
        );
        assert_eq!(mappings[0].change.sources, changed_set.changes[0].sources);

        reset_changed_set_counters();
        let error =
            map_changed_set_with_limit(&snapshot, &changed_set, calculated_work - 1, &mut || false)
                .expect_err("one work item above the maximum must return no mapping");
        assert!(
            error
                .downcast_ref::<ImpactChangedSetPreprocessingExhausted>()
                .is_some()
        );
        assert_eq!(
            CHANGED_SET_WORK_ITEMS.load(Ordering::Relaxed),
            calculated_work - 1
        );

        for (counter, stage) in [
            (&PATH_NODE_INDEX_NODE_VISITS, "node scan"),
            (&PATH_NODE_INDEX_EVIDENCE_VISITS, "evidence scan"),
            (&PATH_NODE_INDEX_SITE_VISITS, "site resolution"),
            (&PATH_NODE_INDEX_EDGE_VISITS, "edge resolution"),
            (&CHANGED_NODE_ID_COPY_VISITS, "path node-ID copy"),
            (
                &CHANGED_CORRELATED_ID_MATERIALIZATION_VISITS,
                "correlated-ID materialization",
            ),
            (
                &CHANGED_SOURCE_MATERIALIZATION_VISITS,
                "source materialization",
            ),
        ] {
            reset_changed_set_counters();
            let result =
                map_changed_set_with_limit(&snapshot, &changed_set, calculated_work, &mut || {
                    counter.load(Ordering::Relaxed) >= 3
                });
            let error = match result {
                Err(error) => error,
                Ok(_) => panic!("cancellation inside {stage} must return no mapping"),
            };
            assert!(error.to_string().contains("cancelled"), "stage: {stage}");
            assert_eq!(counter.load(Ordering::Relaxed), 3, "stage: {stage}");
        }
    }

    /// The pre-filtering full path index, kept as an oracle so the filtered
    /// index must produce the same mappings.
    fn full_path_node_index(snapshot: &GraphSnapshot) -> BTreeMap<String, BTreeSet<String>> {
        let mut index = BTreeMap::<String, BTreeSet<String>>::new();
        let mut insert = |path: &str, node_id: &str| {
            if let Ok(path) = normalize_git_path(path) {
                index.entry(path).or_default().insert(node_id.to_owned());
            }
        };
        for node in &snapshot.nodes {
            for key in ["path", "source_path", "manifest_path", "relative_path"] {
                if let Some(path) = node.properties.get(key).and_then(serde_json::Value::as_str) {
                    insert(path, &node.id);
                }
            }
            if let Some(identity) = node.properties.get("canonical_identity") {
                for key in ["path", "source_path", "relative_path"] {
                    if let Some(path) = identity.get(key).and_then(serde_json::Value::as_str) {
                        insert(path, &node.id);
                    }
                }
            }
        }
        let sites = snapshot
            .sites
            .iter()
            .map(|site| (site.id.as_str(), site))
            .collect::<BTreeMap<_, _>>();
        let edges = snapshot
            .edges
            .iter()
            .map(|edge| (edge.id.as_str(), edge))
            .collect::<BTreeMap<_, _>>();
        for evidence in &snapshot.evidence {
            match evidence.owner_type.as_str() {
                "node" => insert(&evidence.path, &evidence.owner_id),
                "site" => {
                    if let Some(site) = sites.get(evidence.owner_id.as_str()) {
                        insert(&evidence.path, &site.source);
                    }
                }
                "edge" => {
                    if let Some(edge) = edges.get(evidence.owner_id.as_str()) {
                        insert(&evidence.path, &edge.source);
                        if matches!(
                            edge.kind.as_str(),
                            "declares" | "contains" | "defines" | "routes" | "instantiates"
                        ) {
                            insert(&evidence.path, &edge.target);
                        }
                    }
                }
                _ => {}
            }
        }
        index
    }

    fn assert_matches_full_path_index(snapshot: &GraphSnapshot, changed_set: &GitChangedSet) {
        let full = full_path_node_index(snapshot);
        let lookup = |path: Option<&String>| {
            path.and_then(|path| full.get(path.as_str()))
                .map(|ids| ids.iter().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let mappings = map_changed_set_with_limit(snapshot, changed_set, usize::MAX, &mut || false)
            .expect("changed set maps without a limit");
        assert_eq!(mappings.len(), changed_set.changes.len());
        for (mapping, change) in mappings.iter().zip(&changed_set.changes) {
            let old_node_ids = lookup(change.old_path.as_ref());
            let new_node_ids = lookup(change.new_path.as_ref());
            let correlated = old_node_ids
                .iter()
                .chain(&new_node_ids)
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            assert_eq!(&mapping.change, change);
            assert_eq!(mapping.old_node_ids, old_node_ids);
            assert_eq!(mapping.new_node_ids, new_node_ids);
            assert_eq!(mapping.correlated_node_ids, correlated);
        }
    }

    #[test]
    fn filtered_changed_set_index_matches_the_full_path_index() {
        let _guard = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        let (hostile, hostile_set, _) = hostile_changed_set_fixture();
        let mut evidence_paths = graph();
        evidence_paths.nodes.push(NodeRecord {
            id: "identity".to_owned(),
            kind: "file".to_owned(),
            locator: "file:identity".to_owned(),
            display_name: "identity".to_owned(),
            properties: json!({
                "manifest_path": "src/route.ts",
                "canonical_identity": {"relative_path": "src/old.ts"}
            }),
        });
        evidence_paths.edges[2].kind = "routes".to_owned();
        let mut multi_set = rename_set();
        multi_set.changes.extend([
            GitChange {
                status: "modified".to_owned(),
                similarity: None,
                old_path: Some("src/route.ts".to_owned()),
                new_path: Some("src/route.ts".to_owned()),
                sources: vec!["worktree".to_owned()],
            },
            GitChange {
                status: "added".to_owned(),
                similarity: None,
                old_path: None,
                new_path: Some("src/missing.ts".to_owned()),
                sources: vec!["worktree".to_owned()],
            },
            GitChange {
                status: "modified".to_owned(),
                similarity: None,
                old_path: Some("src/type.ts".to_owned()),
                new_path: Some("src/type.ts".to_owned()),
                sources: vec!["committed".to_owned()],
            },
        ]);
        for (snapshot, changed_set) in [
            (graph(), rename_set()),
            (evidence_paths, multi_set),
            (hostile, hostile_set),
        ] {
            assert_matches_full_path_index(&snapshot, &changed_set);
        }
    }

    #[test]
    fn changed_set_work_scales_with_changed_paths_not_snapshot_size() {
        let _guard = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        let small = graph();
        let changed_set = rename_set();

        reset_changed_set_counters();
        let expected = map_changed_set_with_limit(&small, &changed_set, usize::MAX, &mut || false)
            .expect("the small snapshot maps without a limit");
        let small_work = CHANGED_SET_WORK_ITEMS.load(Ordering::Relaxed);
        assert_eq!(
            expected[0].correlated_node_ids,
            ["dev", "file", "package", "symbol"]
        );

        let mut large = small.clone();
        add_unrelated_changed_set_records(&mut large, 5_000);
        let snapshot_records =
            large.nodes.len() + large.sites.len() + large.edges.len() + large.evidence.len();
        assert!(
            snapshot_records > small_work * 1_000,
            "the snapshot must dwarf the work budget: {snapshot_records} records, {small_work} work"
        );

        reset_changed_set_counters();
        let mappings = map_changed_set_with_limit(&large, &changed_set, small_work, &mut || false)
            .expect("unrelated records must not consume the changed-set work budget");
        assert_eq!(mappings, expected);
        assert_eq!(CHANGED_SET_WORK_ITEMS.load(Ordering::Relaxed), small_work);
        assert_eq!(
            PATH_NODE_INDEX_NODE_VISITS.load(Ordering::Relaxed),
            large.nodes.len()
        );
        assert_eq!(
            PATH_NODE_INDEX_EVIDENCE_VISITS.load(Ordering::Relaxed),
            large.evidence.len()
        );
        assert_eq!(
            PATH_NODE_INDEX_EDGE_VISITS.load(Ordering::Relaxed),
            small
                .evidence
                .iter()
                .filter(|evidence| evidence.owner_type == "edge" && evidence.path == "src/new.ts")
                .count(),
            "only edges referenced by matching evidence are resolved"
        );
        assert_eq!(PATH_NODE_INDEX_SITE_VISITS.load(Ordering::Relaxed), 0);

        let error = map_changed_set_with_limit(&large, &changed_set, small_work - 1, &mut || false)
            .expect_err("the matched work is still bounded");
        assert!(
            error
                .downcast_ref::<ImpactChangedSetPreprocessingExhausted>()
                .is_some()
        );
    }

    #[test]
    fn reverse_impact_is_deterministic_filterable_and_has_paths() -> Result<()> {
        let _guard = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("impact preprocessing test lock");
        let _changed_set_guard = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        let graph = graph();
        let condition = render_condition(&graph.edges[0].condition);
        let filters = ImpactFilters::new(
            None,
            vec!["prod".to_owned(), "prod".to_owned()],
            vec![condition.clone(), condition.clone()],
            20,
            20,
        )?;
        assert_eq!(filters.profiles, ["prod"]);
        assert_eq!(filters.conditions, [condition.as_str()]);
        let first = impact(&graph, "path:src/new.ts", Some(&rename_set()), filters)?;
        let second = impact(
            &graph,
            "path:src/new.ts",
            Some(&rename_set()),
            ImpactFilters::new(None, vec!["prod".to_owned()], vec![condition], 20, 20)?,
        )?;
        let cached: ImpactResult = serde_json::from_value(serde_json::to_value(&first)?)?;
        assert_eq!(cached, first);
        assert!(first.root_impacted);
        assert!(first.complete);
        assert_eq!(
            first
                .impacts
                .iter()
                .map(|impact| impact.node.id.as_str())
                .collect::<Vec<_>>(),
            ["file", "package", "route", "symbol", "type"]
        );
        assert_eq!(
            first
                .impacts
                .iter()
                .filter_map(|impact| impact.node.properties["language"].as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["go", "rust", "web"])
        );
        let route = first
            .impacts
            .iter()
            .find(|impact| impact.node.id == "route")
            .unwrap();
        assert_eq!(route.depth, 2);
        assert_eq!(route.dependency_path.len(), 2);
        assert_eq!(route.dependency_path[0].edge.id, "e-route-symbol");
        assert_eq!(route.dependency_path[0].evidence[0].path, "src/route.ts");
        assert!(!route.dependency_path[0].condition_text.is_empty());
        let type_impact = first
            .impacts
            .iter()
            .find(|impact| impact.node.id == "type")
            .unwrap();
        assert_eq!(type_impact.depth, 3);
        assert_eq!(type_impact.dependency_path.len(), 3);
        assert_eq!(serde_json::to_vec(&first)?, serde_json::to_vec(&second)?);

        let excluded = impact(
            &graph,
            "path:src/new.ts",
            Some(&rename_set()),
            ImpactFilters::new(
                None,
                vec!["prod".to_owned()],
                vec!["runtime == client".to_owned()],
                20,
                20,
            )?,
        )?;
        assert_eq!(
            excluded
                .impacts
                .iter()
                .map(|impact| impact.node.id.as_str())
                .collect::<Vec<_>>(),
            ["file"]
        );
        Ok(())
    }

    #[test]
    fn high_fanout_adjacency_is_ordered_once_tightly_bounded_and_cancellable() -> Result<()> {
        let _guard = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("impact preprocessing test lock");
        let edge_count = 256_usize;
        let mut graph = graph();
        graph.edges = (0..edge_count)
            .rev()
            .map(|index| {
                edge(
                    &format!("edge:{:04}", edge_count - index),
                    "fanout:root",
                    &format!("fanout:{index:04}"),
                    "fixture:profile",
                )
            })
            .collect();
        graph.evidence.clear();
        let filters = ImpactFilters::new(None, Vec::new(), Vec::new(), edge_count + 1, edge_count)?;
        let exact_work = edge_count * 3;
        let reset = || {
            for counter in [
                &IMPACT_ADJACENCY_WORK_ITEMS,
                &IMPACT_ADJACENCY_EDGE_SCANS,
                &IMPACT_ADJACENCY_INSERT_VISITS,
                &IMPACT_ADJACENCY_MATERIALIZATION_VISITS,
            ] {
                counter.store(0, Ordering::Relaxed);
            }
        };

        reset();
        let adjacency =
            adjacency_with_limit(&graph, false, &filters, None, exact_work, &mut || false)?;
        let bucket = adjacency.get("fanout:root").expect("fanout bucket");
        assert_eq!(bucket.len(), edge_count);
        assert!(
            bucket
                .windows(2)
                .all(|pair| { (&pair[0].target, &pair[0].id) < (&pair[1].target, &pair[1].id) })
        );
        assert_eq!(
            IMPACT_ADJACENCY_WORK_ITEMS.load(Ordering::Relaxed),
            exact_work
        );
        assert_eq!(
            IMPACT_ADJACENCY_EDGE_SCANS.load(Ordering::Relaxed),
            edge_count
        );
        assert_eq!(
            IMPACT_ADJACENCY_INSERT_VISITS.load(Ordering::Relaxed),
            edge_count
        );
        assert_eq!(
            IMPACT_ADJACENCY_MATERIALIZATION_VISITS.load(Ordering::Relaxed),
            edge_count
        );

        reset();
        let error =
            adjacency_with_limit(&graph, false, &filters, None, exact_work - 1, &mut || false)
                .expect_err("one adjacency work item above the bound returns no adjacency");
        assert!(
            error
                .downcast_ref::<ImpactAdjacencyPreprocessingExhausted>()
                .is_some()
        );

        for (counter, stage) in [
            (&IMPACT_ADJACENCY_INSERT_VISITS, "ordered insertion"),
            (
                &IMPACT_ADJACENCY_MATERIALIZATION_VISITS,
                "ordered materialization",
            ),
        ] {
            reset();
            let result =
                adjacency_with_limit(&graph, false, &filters, None, exact_work, &mut || {
                    counter.load(Ordering::Relaxed) >= 3
                });
            let error = match result {
                Err(error) => error,
                Ok(_) => panic!("cancellation inside {stage} must return no adjacency"),
            };
            assert_eq!(error.to_string(), "graph operation was cancelled");
            assert_eq!(counter.load(Ordering::Relaxed), 3, "stage: {stage}");
            if stage == "ordered materialization" {
                assert_eq!(
                    IMPACT_ADJACENCY_EDGE_SCANS.load(Ordering::Relaxed),
                    edge_count,
                    "ordered materialization must not rescan edges"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn runtime_environment_filter_excludes_static_edges_with_the_same_label() -> Result<()> {
        let _guard = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("runtime index test lock");
        let mut graph = graph();
        let filters = ImpactFilters::new(None, Vec::new(), Vec::new(), 20, 20)?
            .with_runtime_filters(Vec::new(), Vec::new(), vec!["server".to_owned()])?;
        let runtime_contexts = runtime_context_index_cancellable(&graph, &filters, &mut || false)?;
        assert!(
            graph
                .edges
                .iter()
                .all(|edge| !filters.matches(edge, runtime_contexts.as_ref()))
        );

        graph.edges[0].phase = "runtime".to_owned();
        graph.evidence.push(EvidenceRecord {
            owner_type: "edge".to_owned(),
            owner_id: graph.edges[0].id.clone(),
            ordinal: graph.evidence.len() as i64,
            kind: "runtime".to_owned(),
            extractor: "runtime-trace".to_owned(),
            extractor_version: "1.0".to_owned(),
            path: String::new(),
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 1,
            detail: None,
            properties: json!({
                "session_id":"runtime-session",
                "source_session_id":"collector-session",
                "environment":{"name":"server"}
            }),
        });
        let runtime_contexts = runtime_context_index_cancellable(&graph, &filters, &mut || false)?;
        assert!(filters.matches(&graph.edges[0], runtime_contexts.as_ref()));
        Ok(())
    }

    #[test]
    fn runtime_context_index_is_single_pass_bounded_and_cancellable() -> Result<()> {
        let _guard = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("runtime index test lock");
        let mut graph = graph();
        graph.edges[0].phase = "runtime".to_owned();
        graph.evidence = (0..128)
            .map(|ordinal| EvidenceRecord {
                owner_type: "edge".to_owned(),
                owner_id: graph.edges[0].id.clone(),
                ordinal,
                kind: "runtime".to_owned(),
                extractor: "runtime-trace".to_owned(),
                extractor_version: "1.0".to_owned(),
                path: String::new(),
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 1,
                detail: None,
                properties: json!({
                    "session_id": format!("session-{}", ordinal % 4),
                    "source_session_id": format!("source-{}", ordinal % 3),
                    "environment": {
                        "name": format!("environment-{}", ordinal % 2),
                        "runtime": "node",
                        "region": "test-region"
                    },
                    "count": 1,
                    "first_observed_at": format!("2026-01-01T00:00:{:02}Z", ordinal % 60),
                    "last_observed_at": format!("2026-01-01T00:01:{:02}Z", ordinal % 60)
                }),
            })
            .collect();
        let filters = ImpactFilters::new(None, Vec::new(), Vec::new(), 128, 1)?
            .with_runtime_filters(
                Vec::new(),
                vec!["session-1".to_owned()],
                vec!["environment-1".to_owned()],
            )?;

        RUNTIME_CONTEXT_INDEX_BUILDS.store(0, Ordering::Relaxed);
        RUNTIME_CONTEXT_EVIDENCE_VISITS.store(0, Ordering::Relaxed);
        RUNTIME_CONTEXT_WORK_ITEMS.store(0, Ordering::Relaxed);
        RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS.store(0, Ordering::Relaxed);
        let contexts = runtime_context_index_with_limit(&graph, &filters, 10_000, &mut || false)?
            .expect("runtime filters build an index");
        let required_work = RUNTIME_CONTEXT_WORK_ITEMS.load(Ordering::Relaxed);
        assert!(required_work > graph.evidence.len());
        assert_eq!(RUNTIME_CONTEXT_INDEX_BUILDS.load(Ordering::Relaxed), 1);
        assert_eq!(
            RUNTIME_CONTEXT_EVIDENCE_VISITS.load(Ordering::Relaxed),
            128,
            "the evidence input must be scanned exactly once"
        );
        assert_eq!(
            contexts[&graph.edges[0].id],
            depgraph_store::runtime_context_for_edge(&graph, &graph.edges[0]),
            "the indexed context must preserve the store helper semantics"
        );
        for _ in 0..1_000 {
            for edge in &graph.edges {
                let _ = filters.matches(edge, Some(&contexts));
            }
        }
        assert_eq!(
            RUNTIME_CONTEXT_EVIDENCE_VISITS.load(Ordering::Relaxed),
            128,
            "edge matching must not rescan evidence"
        );

        RUNTIME_CONTEXT_WORK_ITEMS.store(0, Ordering::Relaxed);
        runtime_context_index_with_limit(&graph, &filters, required_work, &mut || false)?
            .expect("the exact runtime-context work bound must be accepted");
        assert_eq!(
            RUNTIME_CONTEXT_WORK_ITEMS.load(Ordering::Relaxed),
            required_work
        );
        let over_limit =
            runtime_context_index_with_limit(&graph, &filters, required_work - 1, &mut || false)
                .expect_err("one work item above the hard bound must fail closed");
        assert!(
            over_limit
                .downcast_ref::<ImpactRuntimeContextIndexExhausted>()
                .is_some()
        );

        RUNTIME_CONTEXT_EVIDENCE_VISITS.store(0, Ordering::Relaxed);
        RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS.store(0, Ordering::Relaxed);
        let cancelled = runtime_context_index_with_limit(&graph, &filters, 10_000, &mut || {
            RUNTIME_CONTEXT_EVIDENCE_VISITS.load(Ordering::Relaxed) >= 3
        })
        .expect_err("cancellation inside the evidence scan must fail closed");
        assert_eq!(cancelled.to_string(), "graph operation was cancelled");
        assert_eq!(RUNTIME_CONTEXT_EVIDENCE_VISITS.load(Ordering::Relaxed), 3);

        RUNTIME_CONTEXT_EVIDENCE_VISITS.store(0, Ordering::Relaxed);
        RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS.store(0, Ordering::Relaxed);
        let cancelled = runtime_context_index_with_limit(&graph, &filters, 10_000, &mut || {
            RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS.load(Ordering::Relaxed) >= 1
        })
        .expect_err("cancellation inside set materialization must fail closed");
        assert_eq!(cancelled.to_string(), "graph operation was cancelled");
        assert_eq!(RUNTIME_CONTEXT_EVIDENCE_VISITS.load(Ordering::Relaxed), 128);
        assert_eq!(
            RUNTIME_CONTEXT_OUTPUT_VALUE_VISITS.load(Ordering::Relaxed),
            1
        );

        RUNTIME_CONTEXT_INDEX_BUILDS.store(0, Ordering::Relaxed);
        RUNTIME_CONTEXT_EVIDENCE_VISITS.store(0, Ordering::Relaxed);
        let no_runtime_filters = ImpactFilters::new(None, Vec::new(), Vec::new(), 128, 1)?;
        assert!(
            runtime_context_index_cancellable(&graph, &no_runtime_filters, &mut || false)?
                .is_none()
        );
        assert_eq!(RUNTIME_CONTEXT_INDEX_BUILDS.load(Ordering::Relaxed), 0);
        assert_eq!(RUNTIME_CONTEXT_EVIDENCE_VISITS.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[test]
    fn runtime_impact_path_evidence_respects_the_session_filter() -> Result<()> {
        let _guard = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("runtime index test lock");
        let mut graph = graph();
        let edge = graph
            .edges
            .iter_mut()
            .find(|edge| edge.id == "e-symbol-file")
            .context("fixture edge")?;
        edge.phase = "runtime".to_owned();
        for (ordinal, session) in ["session-a", "session-b"].into_iter().enumerate() {
            graph.evidence.push(EvidenceRecord {
                owner_type: "edge".to_owned(),
                owner_id: edge.id.clone(),
                ordinal: graph.evidence.len() as i64 + ordinal as i64,
                kind: "runtime".to_owned(),
                extractor: "runtime-trace".to_owned(),
                extractor_version: "1.0".to_owned(),
                path: String::new(),
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 1,
                detail: None,
                properties: json!({
                    "session_id":format!("runtime-{session}"),
                    "source_session_id":session,
                    "environment":{"name":"server"}
                }),
            });
        }
        let filters = ImpactFilters::new(None, Vec::new(), Vec::new(), 20, 20)?
            .with_runtime_filters(
                vec!["runtime".to_owned()],
                vec!["session-a".to_owned()],
                vec!["server".to_owned()],
            )?;
        let result = impact(&graph, "id:file", None, filters)?;
        let symbol = result
            .impacts
            .iter()
            .find(|impact| impact.node.id == "symbol")
            .context("runtime impact")?;
        assert_eq!(symbol.dependency_path.len(), 1);
        assert_eq!(symbol.dependency_path[0].evidence.len(), 1);
        assert_eq!(
            symbol.dependency_path[0].evidence[0].properties["source_session_id"],
            json!("session-a")
        );
        Ok(())
    }

    #[test]
    fn depth_and_limits_are_explicit_not_silent() -> Result<()> {
        let _guard = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("impact preprocessing test lock");
        let _changed_set_guard = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        let graph = graph();
        let shallow = impact(
            &graph,
            "path:src/new.ts",
            Some(&rename_set()),
            ImpactFilters::new(Some(1), vec!["prod".to_owned()], Vec::new(), 20, 20)?,
        )?;
        assert_eq!(
            shallow
                .impacts
                .iter()
                .map(|impact| impact.node.id.as_str())
                .collect::<Vec<_>>(),
            ["file", "package", "symbol"]
        );
        let bounded = impact(
            &graph,
            "path:src/new.ts",
            Some(&rename_set()),
            ImpactFilters::new(None, vec!["prod".to_owned()], Vec::new(), 2, 20)?,
        )?;
        assert!(!bounded.complete);
        assert!(
            bounded
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "impact_node_limit_reached")
        );
        let edge_bounded = impact(
            &graph,
            "path:src/new.ts",
            Some(&rename_set()),
            ImpactFilters::new(None, vec!["prod".to_owned()], Vec::new(), 20, 1)?,
        )?;
        assert!(!edge_bounded.complete);
        assert!(
            edge_bounded
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "impact_edge_limit_reached")
        );

        let mut ambiguous = graph;
        ambiguous.nodes[1].display_name = "duplicate".to_owned();
        ambiguous.nodes[2].display_name = "duplicate".to_owned();
        let error = impact(
            &ambiguous,
            "duplicate",
            None,
            ImpactFilters::new(None, Vec::new(), Vec::new(), 20, 20)?,
        )
        .unwrap_err();
        assert!(error.to_string().contains("ambiguous"));
        Ok(())
    }

    fn changed_set_graph() -> GraphSnapshot {
        let mut snapshot = graph();
        snapshot.nodes = ["a", "b", "c", "d", "e", "f", "g", "h"]
            .into_iter()
            .map(|id| node(id, "file", Some(&format!("src/{id}.ts"))))
            .collect();
        snapshot.edges = vec![
            edge("e-c-a", "c", "a", "prod"),
            edge("e-b-a", "b", "a", "prod"),
            edge("e-d-c", "d", "c", "prod"),
            edge("e-d-b", "d", "b", "prod"),
            edge("e-e-d", "e", "d", "prod"),
            edge("e-f-e", "f", "e", "prod"),
            edge("e-g-b", "g", "b", "prod"),
        ];
        snapshot.evidence.clear();
        snapshot
    }

    pub(crate) fn git_change(status: &str, path: &str) -> GitChange {
        GitChange {
            status: status.to_owned(),
            similarity: None,
            old_path: (status == "deleted").then(|| path.to_owned()),
            new_path: (status != "deleted").then(|| path.to_owned()),
            sources: vec!["worktree".to_owned()],
        }
    }

    fn two_file_changed_set() -> GitChangedSet {
        GitChangedSet {
            requested_ref: "main".to_owned(),
            resolved_ref: "a".repeat(40),
            merge_base: "a".repeat(40),
            head: "b".repeat(40),
            repository_prefix: String::new(),
            changes: vec![
                git_change("modified", "src/a.ts"),
                git_change("modified", "src/b.ts"),
                git_change("deleted", "src/gone.ts"),
                git_change("added", "src/missing.ts"),
            ],
        }
    }

    /// Changed-set impact runs the counted preprocessing stages, so it takes
    /// both counter locks in the same order as the existing tests.
    pub(crate) fn lock_impact_counters() -> (
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let preprocessing = IMPACT_PREPROCESSING_TEST_LOCK
            .lock()
            .expect("impact preprocessing test lock");
        let changed_set = CHANGED_SET_TEST_LOCK.lock().expect("changed-set test lock");
        (preprocessing, changed_set)
    }

    fn unbounded_filters() -> Result<ImpactFilters> {
        ImpactFilters::new(None, Vec::new(), Vec::new(), 1_000, 1_000)
    }

    #[test]
    fn edge_kind_filters_keep_legacy_json_and_separate_cache_entries() -> Result<()> {
        let filters = unbounded_filters()?;
        let legacy =
            json!({"profiles": [], "conditions": [], "max_nodes": 1000, "max_edges": 1000});
        assert_eq!(serde_json::to_value(&filters)?, legacy);
        assert_eq!(
            serde_json::from_value::<ImpactFilters>(legacy.clone())?,
            filters
        );
        let allow = filters
            .clone()
            .with_edge_kind_filters(vec![" contains ".to_owned(), "contains".to_owned()], vec![])?;
        assert_eq!(allow.edge_kinds, ["contains"]);
        let exclude = filters
            .clone()
            .with_edge_kind_filters(vec![], vec!["contains".to_owned()])?;
        let key = |f| impact_query_cache_key("snapshot:one", "path:src/a.ts", f);
        let legacy_key = |selector: &str| {
            stable_id_from_value(
                "impact-query",
                &json!({
                    "schema": IMPACT_QUERY_CACHE_SCHEMA_VERSION,
                    "snapshot_id": "snapshot:one",
                    "selector": selector,
                    "filters": legacy,
                }),
            )
        };
        assert_eq!(key(&filters), legacy_key("path:src/a.ts"));
        assert_ne!(
            impact_query_cache_key("snapshot:one", "file:src/a.ts", &filters),
            legacy_key("file:src/a.ts"),
        );
        assert_ne!(key(&filters), key(&allow));
        assert_ne!(key(&filters), key(&exclude));
        assert_ne!(key(&allow), key(&exclude));
        assert!(
            filters
                .clone()
                .with_edge_kind_filters(vec![" ".to_owned()], vec![])
                .is_err()
        );
        assert!(
            filters
                .with_edge_kind_filters(vec![], vec![String::new()])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn edge_kind_selection_applies_in_both_directions_and_exclusion_wins() -> Result<()> {
        let _locks = lock_impact_counters();
        let mut snapshot = changed_set_graph();
        snapshot.edges[0].kind = "contains".to_owned();
        let all = unbounded_filters()?;
        let only = all
            .clone()
            .with_edge_kind_filters(vec!["contains".to_owned()], vec![])?;
        let exclude = all
            .clone()
            .with_edge_kind_filters(vec![], vec!["contains".to_owned()])?;
        let both = all.clone().with_edge_kind_filters(
            vec!["depends_on".to_owned(), "contains".to_owned()],
            vec!["contains".to_owned()],
        )?;
        let reached = |filters| -> Result<Vec<String>> {
            Ok(impact_paths_set(&snapshot, ["src/a.ts"], filters)?
                .impacts
                .into_iter()
                .map(|item| item.node.id)
                .collect())
        };
        assert_eq!(reached(all.clone())?, ["a", "b", "c", "d", "g", "e", "f"]);
        assert_eq!(reached(only)?, ["a", "c"]);
        assert_eq!(reached(exclude.clone())?, ["a", "b", "d", "g", "e", "f"]);
        assert_eq!(reached(both)?, reached(exclude.clone())?);
        let changes = paths_changed_set(["src/a.ts"], || false)?;
        assert!(impact(&snapshot, "file:src/c.ts", Some(&changes), all)?.root_impacted);
        assert!(!impact(&snapshot, "file:src/c.ts", Some(&changes), exclude)?.root_impacted);
        Ok(())
    }

    #[test]
    fn explicit_paths_are_sorted_unique_and_share_changed_set_attribution() -> Result<()> {
        let _locks = lock_impact_counters();
        let snapshot = changed_set_graph();
        let paths = ["src/b.ts", "src/a.ts", "missing.ts", "src/a.ts"];
        let result = impact_paths_set(&snapshot, paths, unbounded_filters()?)?;
        assert!(result.complete);
        assert!(result.changed_set.head.is_empty());
        assert_eq!(result.mappings.len(), 3);
        assert_eq!(result.unmapped.len(), 1);
        assert_eq!(result.unmapped[0].new_path.as_deref(), Some("missing.ts"));
        assert_eq!(result.unmapped[0].reason, UNMAPPED_REASON_NOT_IN_SNAPSHOT);
        assert_eq!(result.changed_nodes.len(), 2);
        let d = result
            .impacts
            .iter()
            .find(|item| item.node.id == "d")
            .expect("d に到達");
        assert_eq!(d.depth, 1);
        assert_eq!(d.changed_paths, ["src/a.ts", "src/b.ts"]);
        assert_eq!(
            result,
            impact_paths_set(&snapshot, paths.into_iter().rev(), unbounded_filters()?)?
        );
        let empty = impact_paths_set(
            &snapshot,
            std::iter::empty::<String>(),
            unbounded_filters()?,
        )?;
        assert!(empty.complete && empty.impacts.is_empty() && empty.mappings.is_empty());
        Ok(())
    }

    #[test]
    fn explicit_path_validation_and_scan_limits_fail_closed() -> Result<()> {
        use crate::{DepgraphResourceLimit, DepgraphServiceError};
        for path in ["", "../a", "/src/a", "a//b", "./a", r"src\a"] {
            assert!(matches!(
                paths_changed_set([path], || false),
                Err(DepgraphServiceError::InvalidRepositoryPath { .. })
            ));
        }
        assert!(matches!(
            paths_changed_set(["a"], || true),
            Err(DepgraphServiceError::Cancelled)
        ));
        assert!(matches!(
            paths_changed_set(std::iter::repeat("a"), || false),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::ChangedPaths,
                ..
            })
        ));
        let path = "a".repeat(255);
        assert!(matches!(
            paths_changed_set(std::iter::repeat(&path), || false),
            Err(DepgraphServiceError::ResourceLimitExceeded {
                limit: DepgraphResourceLimit::InputBytes,
                ..
            })
        ));
        let snapshot = graph();
        let count = snapshot.nodes.len()
            + snapshot.sites.len()
            + snapshot.edges.len()
            + snapshot.evidence.len();
        check_snapshot_scan_limit(&snapshot, count)?;
        let error =
            check_snapshot_scan_limit(&snapshot, count - 1).expect_err("全体走査の上限を超える");
        assert_eq!(
            resource_limit(&error),
            Some((
                DepgraphResourceLimit::PreprocessingWorkItems,
                (count - 1) as u64
            ))
        );
        Ok(())
    }

    #[test]
    fn raw_file_ids_resolve_in_deps_impact_and_why_on_completed_and_partial_snapshots() -> Result<()>
    {
        use crate::{
            CancellationToken, DependenciesRequest, DependencyDirection, DepgraphCapabilitySet,
            DepgraphService, DepgraphServiceConfig, DepgraphServiceLimits, ExplainPathRequest,
            ImpactRequest,
        };
        let root = tempfile::tempdir()?;
        let store_path = root.path().join("cache/graph.db");
        let mut store = depgraph_store::Store::open(&store_path)?;
        let source = format!("file:sha256:{}", "a".repeat(64));
        let target = "file:partial";
        let mut events =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson")
                .replace("file:sha256:source", &source)
                .replace("file:sha256:target", target)
                .lines()
                .map(serde_json::from_str::<serde_json::Value>)
                .collect::<serde_json::Result<Vec<_>>>()?;
        events.sort_by_key(|event| event["event"] == "edge_upsert");
        for status in ["completed", "partial"] {
            store.start_scan(status, root.path(), false)?;
            for event in &mut events {
                event["scan_id"] = json!(status);
                store.ingest_event(event)?;
            }
            store.finish_scan(status, status, None, status == "completed")?;
        }
        drop(store);
        let service = DepgraphService::new(DepgraphServiceConfig::new(
            root.path(),
            &store_path,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )?);
        let token = CancellationToken::new();
        let deps = DependenciesRequest::try_new(
            &source,
            DependencyDirection::Outgoing,
            false,
            GraphQueryFilter::default(),
            10,
        )?;
        let impact = ImpactRequest::try_new(&source, None, unbounded_filters()?)?;
        let why = ExplainPathRequest::try_new(&source, target, GraphQueryFilter::default(), 10)?;
        let _locks = lock_impact_counters();
        for locator in ["current", "attempt:partial"] {
            let mut snapshot = service.start_snapshot_request(locator)?;
            let dependencies = service.dependencies(&mut snapshot, &deps, &token)?;
            assert_eq!(dependencies.traversal().root.id, source);
            assert_eq!(dependencies.traversal().edges.len(), 1);
            assert_eq!(dependencies.traversal().edges[0].target, target);
            let result = service.impact(&mut snapshot, &impact, &token)?;
            assert_eq!(result.impact().root.id, source);
            assert!(result.impact().root_impacted);
            let explanation = service.explain_path(&mut snapshot, &why, &token)?;
            assert!(explanation.path().path_found);
            assert_eq!(explanation.path().steps.len(), 1);
            assert_eq!(explanation.path().from.id, source);
            assert_eq!(explanation.path().to.id, target);
        }
        Ok(())
    }

    #[test]
    fn service_attempt_requires_matching_head_but_explicit_paths_do_not_need_git() -> Result<()> {
        use crate::{
            CancellationToken, ChangedSetImpactRequest, DepgraphCapabilitySet, DepgraphService,
            DepgraphServiceConfig, DepgraphServiceError, DepgraphServiceLimits,
        };
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("repo");
        fs::create_dir(&root)?;
        let store_path = temporary.path().join("cache/graph.db");
        let mut store = depgraph_store::Store::open(&store_path)?;
        let service = DepgraphService::new(DepgraphServiceConfig::new(
            &root,
            &store_path,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )?);
        let token = CancellationToken::new();
        let request = ChangedSetImpactRequest::try_new("HEAD", unbounded_filters()?)?;
        let stage = |store: &mut depgraph_store::Store,
                     id: &str,
                     revision: Option<&str>|
         -> Result<()> {
            store.start_scan_with_revision(id, &root, false, revision)?;
            store.ingest_event(&json!({
                "event": "node_upsert", "scan_id": id,
                "node": {"kind":"file", "id":"a", "locator":"file:a.rs", "properties":{"path":"a.rs"}}
            }))?;
            store.finish_scan(id, "partial", None, false)?;
            Ok(())
        };
        store.start_scan("promoted", &root, false)?;
        store.ingest_event(&json!({
            "event": "scan_completed", "scan_id": "promoted", "coverage": CoverageRecord::default()
        }))?;
        store.finish_scan("promoted", "completed", None, true)?;
        let stable_id = store
            .current_snapshot_id()?
            .expect("完了したスナップショット");
        let mut pinned = service.start_snapshot_request(&stable_id)?;
        assert!(matches!(
            service.impact_changed_set(&mut pinned, &request, &token),
            Err(DepgraphServiceError::InvalidInput)
        ));
        assert!(matches!(
            service.start_snapshot_request("attempt:promoted"),
            Err(DepgraphServiceError::InvalidInput)
        ));
        stage(&mut store, "no-revision", None)?;
        let mut missing = service.start_snapshot_request("attempt:no-revision")?;
        let _locks = lock_impact_counters();
        let explicit =
            service.impact_paths_set(&mut missing, ["a.rs"], request.filters(), &token)?;
        assert_eq!(explicit.impact().impacts.len(), 1);
        assert_eq!(explicit.impact().impacts[0].node.id, "a");
        assert_eq!(explicit.snapshot_id().as_str(), "attempt:no-revision");
        run_git(&root, &["init", "--quiet"]);
        run_git(&root, &["config", "user.email", "test@example.invalid"]);
        run_git(&root, &["config", "user.name", "Test"]);
        run_git(&root, &["commit", "--quiet", "--allow-empty", "-m", "base"]);
        let head = run_git(&root, &["rev-parse", "HEAD"]);
        fs::write(root.join("a.rs"), "// new")?;
        stage(&mut store, "matching", Some(&head))?;
        let mut attempt = service.start_snapshot_request("attempt:matching")?;
        let result = service.impact_changed_set(&mut attempt, &request, &token)?;
        assert_eq!(result.snapshot_id().as_str(), "attempt:matching");
        assert_eq!(result.impact().changed_set.head, head);
        assert_eq!(result.impact().impacts, explicit.impact().impacts);
        assert!(matches!(
            service.impact_changed_set(&mut missing, &request, &token),
            Err(DepgraphServiceError::SnapshotWorktreeMismatch)
        ));
        run_git(
            &root,
            &["commit", "--quiet", "--allow-empty", "-m", "ahead"],
        );
        assert!(matches!(
            service.impact_changed_set(&mut attempt, &request, &token),
            Err(DepgraphServiceError::SnapshotWorktreeMismatch)
        ));
        assert!(matches!(
            service.start_snapshot_request("attempt:unknown"),
            Err(DepgraphServiceError::NotFound)
        ));
        Ok(())
    }

    #[test]
    fn changed_set_impact_equals_the_union_of_per_node_impacts() -> Result<()> {
        let _guards = lock_impact_counters();
        let snapshot = changed_set_graph();
        let result = impact_changed_set(&snapshot, &two_file_changed_set(), unbounded_filters()?)?;

        let mut expected = BTreeMap::<String, usize>::new();
        for changed in ["a", "b"] {
            let single = impact(
                &snapshot,
                &format!("id:{changed}"),
                None,
                unbounded_filters()?,
            )?;
            assert!(single.complete);
            for item in single.impacts {
                expected
                    .entry(item.node.id)
                    .and_modify(|depth| *depth = (*depth).min(item.depth))
                    .or_insert(item.depth);
            }
        }
        let actual = result
            .impacts
            .iter()
            .map(|item| (item.node.id.clone(), item.depth))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(actual, expected);
        assert!(result.complete);
        assert_eq!(result.mode, CHANGED_SET_IMPACT_MODE);
        assert_eq!(
            result
                .changed_nodes
                .iter()
                .map(|node| node.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        for item in &result.impacts {
            assert!(["a", "b"].contains(&item.changed_node_id.as_str()));
            assert_eq!(item.dependency_path.len(), item.depth, "{}", item.node.id);
            match (item.dependency_path.first(), item.dependency_path.last()) {
                (Some(first), Some(last)) => {
                    assert_eq!(first.edge.source, item.node.id);
                    assert_eq!(last.edge.target, item.changed_node_id);
                    for pair in item.dependency_path.windows(2) {
                        assert_eq!(pair[0].edge.target, pair[1].edge.source);
                    }
                }
                _ => assert_eq!(item.changed_node_id, item.node.id),
            }
        }
        Ok(())
    }

    #[test]
    fn changed_set_impact_attributes_every_reaching_changed_path() -> Result<()> {
        let _guards = lock_impact_counters();
        let result = impact_changed_set(
            &changed_set_graph(),
            &two_file_changed_set(),
            unbounded_filters()?,
        )?;
        let attribution = result
            .impacts
            .iter()
            .map(|item| (item.node.id.as_str(), item.changed_paths.clone()))
            .collect::<BTreeMap<_, _>>();
        let a = vec!["src/a.ts".to_owned()];
        let both = vec!["src/a.ts".to_owned(), "src/b.ts".to_owned()];
        assert_eq!(attribution["a"], a);
        assert_eq!(
            attribution["b"], both,
            "a changed node reached from another"
        );
        assert_eq!(attribution["c"], a);
        assert_eq!(attribution["d"], both);
        assert_eq!(attribution["e"], both);
        assert_eq!(attribution["f"], both);
        assert_eq!(attribution["g"], both);
        assert!(!attribution.contains_key("h"));
        Ok(())
    }

    #[test]
    fn changed_set_impact_lists_deleted_and_missing_paths_as_unmapped() -> Result<()> {
        let _guards = lock_impact_counters();
        let result = impact_changed_set(
            &changed_set_graph(),
            &two_file_changed_set(),
            unbounded_filters()?,
        )?;
        assert_eq!(
            result.unmapped,
            [
                UnmappedChange {
                    status: "deleted".to_owned(),
                    old_path: Some("src/gone.ts".to_owned()),
                    new_path: None,
                    reason: UNMAPPED_REASON_DELETED.to_owned(),
                },
                UnmappedChange {
                    status: "added".to_owned(),
                    old_path: None,
                    new_path: Some("src/missing.ts".to_owned()),
                    reason: UNMAPPED_REASON_NOT_IN_SNAPSHOT.to_owned(),
                },
            ]
        );
        assert_eq!(result.mappings.len(), 4);
        let unmapped_diagnostics = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "changed_path_unmapped")
            .count();
        assert_eq!(unmapped_diagnostics, 2);
        Ok(())
    }

    #[test]
    fn changed_set_impact_order_is_depth_then_node_id_and_repeatable() -> Result<()> {
        let _guards = lock_impact_counters();
        let snapshot = changed_set_graph();
        let first = impact_changed_set(&snapshot, &two_file_changed_set(), unbounded_filters()?)?;
        let order = first
            .impacts
            .iter()
            .map(|item| (item.depth, item.node.id.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            order,
            [
                (0, "a"),
                (0, "b"),
                (1, "c"),
                (1, "d"),
                (1, "g"),
                (2, "e"),
                (3, "f")
            ]
        );
        let mut reversed = snapshot.clone();
        reversed.nodes.reverse();
        reversed.edges.reverse();
        let mut changes = two_file_changed_set();
        changes.changes.reverse();
        let second = impact_changed_set(&reversed, &changes, unbounded_filters()?)?;
        assert_eq!(
            serde_json::to_value(&first.impacts)?,
            serde_json::to_value(&second.impacts)?
        );
        Ok(())
    }

    #[test]
    fn changed_set_impact_depth_and_node_limits_are_explicit() -> Result<()> {
        let _guards = lock_impact_counters();
        let snapshot = changed_set_graph();
        let shallow = impact_changed_set(
            &snapshot,
            &two_file_changed_set(),
            ImpactFilters::new(Some(1), Vec::new(), Vec::new(), 1_000, 1_000)?,
        )?;
        assert!(
            shallow.complete,
            "a depth bound is a filter, not truncation"
        );
        assert_eq!(
            shallow
                .impacts
                .iter()
                .map(|item| item.node.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "c", "d", "g"]
        );
        let shallow_attribution = shallow
            .impacts
            .iter()
            .map(|item| (item.node.id.as_str(), item.changed_paths.clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            shallow_attribution["d"],
            ["src/b.ts"],
            "src/a.ts reaches d only at depth 2"
        );

        let node_bounded = impact_changed_set(
            &snapshot,
            &two_file_changed_set(),
            ImpactFilters::new(None, Vec::new(), Vec::new(), 3, 1_000)?,
        )?;
        assert!(!node_bounded.complete);
        assert!(node_bounded.impacts.len() <= 3);
        assert!(
            node_bounded
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "impact_node_limit_reached")
        );

        let edge_bounded = impact_changed_set(
            &snapshot,
            &two_file_changed_set(),
            ImpactFilters::new(None, Vec::new(), Vec::new(), 1_000, 2)?,
        )?;
        assert!(!edge_bounded.complete);
        assert!(
            edge_bounded
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "impact_edge_limit_reached")
        );
        Ok(())
    }

    #[test]
    fn changed_set_impact_with_no_changes_is_empty_and_complete() -> Result<()> {
        let _guards = lock_impact_counters();
        let mut changes = two_file_changed_set();
        changes.changes.clear();
        let result = impact_changed_set(&changed_set_graph(), &changes, unbounded_filters()?)?;
        assert!(result.complete);
        assert!(result.impacts.is_empty());
        assert!(result.unmapped.is_empty());
        assert!(result.changed_nodes.is_empty());
        Ok(())
    }

    #[test]
    fn changed_set_impact_is_cancellable() -> Result<()> {
        let _guards = lock_impact_counters();
        let error = impact_changed_set_cancellable(
            &changed_set_graph(),
            &two_file_changed_set(),
            unbounded_filters()?,
            || true,
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancel"), "{error:#}");
        Ok(())
    }

    #[test]
    fn changed_path_attribution_work_is_bounded() -> Result<()> {
        let _guards = lock_impact_counters();
        let snapshot = changed_set_graph();
        let filters = unbounded_filters()?;
        let reverse = adjacency_cancellable(&snapshot, true, &filters, None, &mut || false)?;
        let seeds = BTreeMap::from([
            ("src/a.ts", BTreeSet::from(["a"])),
            ("src/b.ts", BTreeSet::from(["b"])),
        ]);
        let scoped = ["a", "b", "c", "d", "e", "f", "g"]
            .into_iter()
            .collect::<BTreeSet<_>>();
        let attribution = attribute_changed_paths_with_limit(
            &seeds,
            &scoped,
            &reverse,
            &filters,
            usize::MAX,
            &mut || false,
        )?;
        assert_eq!(attribution["f"].len(), 2);
        let error =
            attribute_changed_paths_with_limit(&seeds, &scoped, &reverse, &filters, 3, &mut || {
                false
            })
            .unwrap_err();
        assert!(is_resource_exhausted(&error), "{error:#}");
        Ok(())
    }

    #[test]
    fn read_git_churn_matches_per_commit_semantics_for_root_merge_empty_and_subdir() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        run_git(root, &["init", "-b", "main"]);
        run_git(root, &["config", "user.email", "test@example.com"]);
        run_git(root, &["config", "user.name", "Test User"]);

        fs::create_dir_all(root.join("pkg/src"))?;
        fs::write(root.join("pkg/src/a.rs"), "fn a() {}\n")?;
        run_git(root, &["add", "."]);
        run_git(root, &["commit", "-m", "root commit"]);

        run_git(root, &["commit", "--allow-empty", "-m", "empty commit"]);

        run_git(root, &["checkout", "-b", "side"]);
        fs::write(root.join("pkg/src/b.rs"), "fn b() {}\n")?;
        run_git(root, &["add", "."]);
        run_git(root, &["commit", "-m", "side commit"]);

        run_git(root, &["checkout", "main"]);
        fs::write(root.join("pkg/src/c.rs"), "fn c() {}\n")?;
        run_git(root, &["add", "."]);
        run_git(root, &["commit", "-m", "main commit"]);

        run_git(root, &["merge", "--no-ff", "side", "-m", "merge side"]);

        fs::write(root.join("pkg/src/a.rs"), "fn a() { let _ = 1; }\n")?;
        fs::write(root.join("outside.txt"), "x\n")?;
        run_git(root, &["add", "."]);
        run_git(root, &["commit", "-m", "update a and outside"]);

        let head = run_git(root, &["rev-parse", "HEAD"]).to_ascii_lowercase();
        let churn = read_git_churn_cancellable(root, 20, &[], || false)?;
        assert_eq!(churn.head, head);
        assert_eq!(
            churn.counts_by_path,
            BTreeMap::from([
                ("outside.txt".to_owned(), 1),
                ("pkg/src/a.rs".to_owned(), 2),
                ("pkg/src/b.rs".to_owned(), 1),
                ("pkg/src/c.rs".to_owned(), 1),
            ])
        );

        let subdir_churn = read_git_churn_cancellable(&root.join("pkg"), 20, &[], || false)?;
        assert_eq!(
            subdir_churn.counts_by_path,
            BTreeMap::from([
                ("src/a.rs".to_owned(), 2),
                ("src/b.rs".to_owned(), 1),
                ("src/c.rs".to_owned(), 1),
            ])
        );

        let filtered =
            read_git_churn_cancellable(root, 20, &["pkg/src/a.rs".to_owned()], || false)?;
        assert_eq!(
            filtered.counts_by_path,
            BTreeMap::from([("pkg/src/a.rs".to_owned(), 2)])
        );

        let cancelled = read_git_churn_cancellable(root, 20, &[], || true)
            .expect_err("cancelled churn query must fail");
        assert!(cancelled.to_string().contains("cancel"), "{cancelled:#}");
        Ok(())
    }

    #[test]
    fn read_git_churn_bisects_when_combined_output_exceeds_per_commit_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        run_git(root, &["init", "-b", "main"]);
        run_git(root, &["config", "user.email", "test@example.com"]);
        run_git(root, &["config", "user.name", "Test User"]);

        fs::create_dir_all(root.join("pkg/src"))?;
        fs::create_dir_all(root.join("other"))?;
        for idx in 0..4 {
            fs::write(
                root.join(format!("pkg/src/file_{idx}.rs")),
                format!("// {idx}\n"),
            )?;
            fs::write(
                root.join(format!(
                    "other/very_long_outside_file_name_{idx:02}_padding.txt"
                )),
                format!("{idx}\n"),
            )?;
            run_git(root, &["add", "."]);
            run_git(root, &["commit", "-m", &format!("commit {idx}")]);
        }

        // Each commit under `pkg/` emits `"pkg/src/file_X.rs\0"` (18 bytes), so 4 commits
        // combined emit 72 bytes (> 32), while each single commit fits under 32 bytes.
        // Without the `:(top,literal)pkg/` pathspec, each commit would also emit the 51-byte
        // `other/...` path and fail even after bisecting to a single commit.
        let subdir =
            read_git_churn_with_output_limit_cancellable(&root.join("pkg"), 20, &[], 32, || false)?;
        assert_eq!(
            subdir.counts_by_path,
            BTreeMap::from([
                ("src/file_0.rs".to_owned(), 1),
                ("src/file_1.rs".to_owned(), 1),
                ("src/file_2.rs".to_owned(), 1),
                ("src/file_3.rs".to_owned(), 1),
            ])
        );

        // When a single commit genuinely exceeds the per-commit byte cap, it must fail
        // with `InputBytes` resource exhaustion rather than looping forever.
        let single_overflow =
            read_git_churn_with_output_limit_cancellable(&root.join("pkg"), 20, &[], 10, || false)
                .expect_err("single commit exceeding output cap must fail");
        assert!(
            is_input_bytes_exhausted(&single_overflow),
            "{single_overflow:#}"
        );
        Ok(())
    }
}
