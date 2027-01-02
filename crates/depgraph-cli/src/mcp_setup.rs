use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{IsTerminal as _, Read as _, Write as _},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context as _, Result, bail};
use depgraph_agent_contract::{
    AgentHostCapabilityProfile, AgentHostFormat, agent_host_launch_arguments,
};
use depgraph_core::{
    DepgraphCapabilitySet, DepgraphServiceConfig, DepgraphServiceLimits, StoreLockGuard,
    acquire_store_writer_lock, compiler_pack_host_target, default_store_path,
    worker::preflight_web_runtime,
};
use depgraph_operation::{
    OperationRunnerExclusionGuard, operation_journal_path, try_acquire_operation_runner_exclusion,
};
use directories::{BaseDirs, ProjectDirs};
use serde::Deserialize;
use serde_json::{Map as JsonMap, Value as JsonValue};
use sha2::{Digest as _, Sha256};
use toml_edit::{DocumentMut, Item as TomlItem, Table as TomlTable};

use crate::agent_config::{
    AgentConfigRequest, current_snapshot_if_valid, generate_with_verified_package,
    validated_binding, verify_package_for_executable,
};

const OFFICIAL_REPOSITORY: &str = "TamaT-LLC/depgraph-cli";
const MAX_GITHUB_API_TOKEN_BYTES: usize = 512;
const MAX_GITHUB_RELEASE_API_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RELEASE_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_RELEASE_ARCHIVE_ENTRIES: usize = 250_000;
const MAX_RELEASE_EXPANDED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_SMALL_ASSET_BYTES: u64 = 1024 * 1024;
const MAX_HOST_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum McpHost {
    Codex,
    Claude,
    Cursor,
    Grok,
    Antigravity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum McpScope {
    Project,
    User,
}

impl McpScope {
    const ALL: [Self; 2] = [Self::Project, Self::User];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
        }
    }

    fn configuration_root(self, repository_root: &Path) -> Result<PathBuf> {
        match self {
            Self::Project => Ok(repository_root.to_path_buf()),
            Self::User => BaseDirs::new()
                .context("MCP user scope has no home directory")?
                .home_dir()
                .canonicalize()
                .context("MCP user-scope home directory is unavailable"),
        }
    }

    fn server_name(self, repository_root: &Path) -> Result<String> {
        if self == Self::Project {
            return Ok("depgraph".to_owned());
        }
        let root = repository_root
            .to_str()
            .context("MCP user scope requires a UTF-8 repository path")?;
        let digest = hex::encode(Sha256::digest(root.as_bytes()));
        Ok(format!("depgraph-{}", &digest[..16]))
    }
}

impl McpHost {
    const ALL: [Self; 5] = [
        Self::Codex,
        Self::Claude,
        Self::Cursor,
        Self::Grok,
        Self::Antigravity,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Grok => "grok",
            Self::Antigravity => "antigravity",
        }
    }

    pub(crate) const fn display_name(self) -> &'static str {
        match self {
            Self::Codex => "Codex",
            Self::Claude => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Grok => "Grok",
            Self::Antigravity => "Antigravity",
        }
    }

    pub(crate) const fn activation_hint(self, scope: McpScope) -> &'static str {
        match (self, scope) {
            (Self::Codex, McpScope::Project) => {
                "trust this folder in Codex, then restart Codex to connect the project-scoped depgraph server"
            }
            (Self::Codex, McpScope::User) => {
                "restart Codex to connect the user-scoped depgraph server"
            }
            (Self::Claude, McpScope::Project) => {
                "restart Claude Code and approve the project-scoped depgraph server when prompted"
            }
            (Self::Claude, McpScope::User) => {
                "restart Claude Code to connect the user-scoped depgraph server"
            }
            (Self::Cursor, McpScope::Project) => {
                "restart Cursor to connect the project-scoped depgraph server"
            }
            (Self::Cursor, McpScope::User) => {
                "restart Cursor to connect the user-scoped depgraph server"
            }
            (Self::Grok, McpScope::Project) => {
                "trust this folder in Grok, then refresh Grok MCP servers to connect the project-scoped depgraph server"
            }
            (Self::Grok, McpScope::User) => {
                "refresh Grok MCP servers to connect the user-scoped depgraph server"
            }
            (Self::Antigravity, McpScope::Project) => {
                "trust this workspace in Antigravity, then restart or reload Antigravity MCP servers to connect the project-scoped depgraph server"
            }
            (Self::Antigravity, McpScope::User) => {
                "restart or reload Antigravity MCP servers to connect the user-scoped depgraph server"
            }
        }
    }

    const fn agent_format(self) -> AgentHostFormat {
        match self {
            Self::Codex | Self::Grok => AgentHostFormat::Codex,
            Self::Claude | Self::Cursor | Self::Antigravity => AgentHostFormat::ClaudeDesktop,
        }
    }

    const fn relative_config_components(self, scope: McpScope) -> &'static [&'static str] {
        match (self, scope) {
            (Self::Codex, _) => &[".codex", "config.toml"],
            (Self::Claude, McpScope::Project) => &[".mcp.json"],
            (Self::Claude, McpScope::User) => &[".claude.json"],
            (Self::Cursor, _) => &[".cursor", "mcp.json"],
            (Self::Grok, _) => &[".grok", "config.toml"],
            (Self::Antigravity, McpScope::Project) => &[".agents", "mcp_config.json"],
            (Self::Antigravity, McpScope::User) => &[".gemini", "config", "mcp_config.json"],
        }
    }

    fn config_path(self, scope: McpScope, repository_root: &Path) -> Result<PathBuf> {
        let mut path = scope.configuration_root(repository_root)?;
        for component in self.relative_config_components(scope) {
            path.push(component);
        }
        Ok(path)
    }

    const fn is_json(self) -> bool {
        matches!(self, Self::Claude | Self::Cursor | Self::Antigravity)
    }
}

pub(crate) struct McpWorkflowRequest {
    pub(crate) host: McpHost,
    pub(crate) scope: McpScope,
    pub(crate) requested_root: PathBuf,
    pub(crate) explicit_store: Option<PathBuf>,
}

pub(crate) struct McpSetupOutput {
    pub(crate) root: PathBuf,
    pub(crate) store: PathBuf,
    pub(crate) runtime: PathBuf,
    pub(crate) compiler_pack: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) server_name: String,
    pub(crate) snapshot_id: String,
    pub(crate) tool_count: usize,
    pub(crate) reused_assets: usize,
    pub(crate) downloaded_assets: usize,
    pub(crate) config_changed: bool,
}

pub(crate) struct McpStatusOutput {
    pub(crate) root: PathBuf,
    pub(crate) store: PathBuf,
    pub(crate) runtime: PathBuf,
    pub(crate) compiler_pack: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) server_name: String,
    pub(crate) snapshot_id: String,
    pub(crate) tool_count: usize,
    pub(crate) trust_hint: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StateRetention {
    NotRetained,
    OtherEntryRemains,
    InspectionFailed,
}

pub(crate) struct McpUninstallOutput {
    pub(crate) root: PathBuf,
    pub(crate) store: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) server_name: String,
    pub(crate) config_changed: bool,
    pub(crate) removed_state_files: usize,
    pub(crate) state_retention: StateRetention,
}

pub(crate) fn setup(
    request: &McpWorkflowRequest,
    refresh_snapshot: bool,
) -> Result<McpSetupOutput> {
    let binding = resolve_binding(request)?;
    let _lifecycle = acquire_repository_lifecycle_exclusion(&binding.config)?;
    let roots = ManagedRoots::for_current_host()?;
    let mut layout = roots.current_layout()?;
    let server_name = request.scope.server_name(binding.config.canonical_root())?;
    let config_path = request
        .host
        .config_path(request.scope, binding.config.canonical_root())?;
    preflight_host_ownership(
        request.host,
        request.scope,
        &server_name,
        &binding.config,
        &config_path,
        &roots,
    )?;
    if refresh_snapshot || current_snapshot_if_valid(&binding.config)?.is_none() {
        preflight_safe_scan_runtime(binding.config.canonical_root())?;
    }
    let curl = CurlClient::discover(binding.config.canonical_root())?;
    let release = fetch_release_metadata(&curl, &layout)?;
    layout.prepare_directories()?;
    let _lock = CacheLock::acquire(&layout.target_root)?;
    let (reused_assets, downloaded_assets) = prepare_release_assets(&curl, &layout, &release)?;
    verify_checksum_sidecars(&layout, &release)?;
    prepare_extractions(&layout, false)?;

    let agent_inputs = AgentInputPaths::new(&layout);
    let agent_request = agent_inputs.request(request.host, &binding, &release, &layout)?;
    let package = match verify_package_for_executable(&agent_request, &layout.core_path()) {
        Ok(package) => package,
        Err(first_error) => {
            prepare_extractions(&layout, true)?;
            verify_package_for_executable(&agent_request, &layout.core_path()).with_context(
                || {
                    format!(
                        "MCP setup could not repair the verified artifact cache after: {first_error:#}"
                    )
                },
            )?
        }
    };
    let verified_binding = validated_binding(&agent_request)?;
    if !verified_binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed before the safe scan")?;
    }
    if refresh_snapshot || current_snapshot_if_valid(&verified_binding)?.is_none() {
        run_safe_scan(package.core(), &layout.runtime_root(), &verified_binding)?;
    }
    let generated = generate_with_verified_package(&agent_request, package)?;
    let configuration =
        lifecycle_configuration(request.host, &server_name, &generated.configuration)?;
    let config_changed = install_host_configuration(
        request.host,
        request.scope,
        &server_name,
        &verified_binding,
        &config_path,
        &roots,
        &configuration,
    )?;

    Ok(McpSetupOutput {
        root: generated.canonical_root,
        store: generated.canonical_store,
        runtime: layout.runtime_root(),
        compiler_pack: layout.compiler_root(),
        config: config_path,
        server_name,
        snapshot_id: generated.current_snapshot_id,
        tool_count: generated.tool_count,
        reused_assets,
        downloaded_assets,
        config_changed,
    })
}

pub(crate) fn status(request: &McpWorkflowRequest) -> Result<McpStatusOutput> {
    let binding = resolve_binding(request)?;
    let roots = ManagedRoots::for_current_host()?;
    let layout = roots.current_layout()?;
    let server_name = request.scope.server_name(binding.config.canonical_root())?;
    let config_path = request
        .host
        .config_path(request.scope, binding.config.canonical_root())?;
    diagnose_host_launch(
        request,
        &binding.config,
        &config_path,
        &server_name,
        &roots,
        &layout,
    )?;
    layout.verify_existing_directories()?;
    let _lock = CacheLock::acquire(&layout.target_root)?;
    let curl = CurlClient::discover(binding.config.canonical_root())?;
    let release = fetch_release_metadata(&curl, &layout)?;
    verify_cached_assets(&layout, &release, request, &binding.config)?;
    verify_checksum_sidecars(&layout, &release)?;
    let agent_inputs = AgentInputPaths::new(&layout);
    let agent_request = agent_inputs.request(request.host, &binding, &release, &layout)?;
    let package = verify_package_for_executable(&agent_request, &layout.core_path())?;
    let generated = generate_with_verified_package(&agent_request, package)?;
    let configuration =
        lifecycle_configuration(request.host, &server_name, &generated.configuration)?;
    verify_host_configuration(
        request.host,
        request.scope,
        &server_name,
        &config_path,
        &configuration,
    )?;
    let trust_hint = match (request.host, request.scope) {
        (McpHost::Codex, McpScope::Project) => codex_user_configuration()
            .and_then(|path| codex_trust_hint(&path, &generated.canonical_root)),
        _ => None,
    };
    Ok(McpStatusOutput {
        root: generated.canonical_root,
        store: generated.canonical_store,
        runtime: layout.runtime_root(),
        compiler_pack: layout.compiler_root(),
        config: config_path,
        server_name,
        snapshot_id: generated.current_snapshot_id,
        tool_count: generated.tool_count,
        trust_hint,
    })
}

fn codex_user_configuration() -> Option<PathBuf> {
    let home = match std::env::var_os("CODEX_HOME").filter(|home| !home.is_empty()) {
        Some(home) => PathBuf::from(home),
        None => BaseDirs::new()?.home_dir().join(".codex"),
    };
    Some(home.join("config.toml"))
}

/// Codex skips the project configuration of a folder that the user has not
/// trusted, and says nothing about it. This only reads the user configuration.
fn codex_trust_hint(user_configuration: &Path, root: &Path) -> Option<String> {
    let text = match fs::read_to_string(user_configuration) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        read => read,
    };
    let Some(document) = text.ok().and_then(|text| text.parse::<DocumentMut>().ok()) else {
        return Some(format!(
            "cannot read {} to check whether Codex trusts this repository; Codex skips the project configuration of an untrusted folder",
            user_configuration.display()
        ));
    };
    if codex_trust_level(&document, root) == Some("trusted") {
        return None;
    }
    Some(format!(
        "{} does not mark {} as trusted, and Codex skips the project configuration of a folder that it does not trust; if the depgraph tools do not appear, trust this folder in Codex and restart it",
        user_configuration.display(),
        root.display()
    ))
}

/// A linked worktree without an entry of its own follows the main worktree.
/// Codex does not resolve a symbolic link in an entry, and neither does this.
fn codex_trust_level<'a>(user_configuration: &'a DocumentMut, root: &Path) -> Option<&'a str> {
    let projects = user_configuration.get("projects")?.as_table_like()?;
    let level_of = |folder: &Path| {
        let folder = comparable_path(&folder.to_string_lossy());
        let (_, project) = projects
            .iter()
            .find(|(path, _)| comparable_path(path) == folder)?;
        project.get("trust_level")?.as_str()
    };
    level_of(root).or_else(|| level_of(&main_worktree_root(root)?))
}

/// Codex writes Windows paths without the verbatim prefix and in lower case.
fn comparable_path(path: &str) -> String {
    if !cfg!(windows) {
        return path.to_owned();
    }
    match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}").to_lowercase(),
        None => path.strip_prefix(r"\\?\").unwrap_or(path).to_lowercase(),
    }
}

/// The root of the main worktree, if `root` is a linked one. Its Git directory
/// is `<main>/.git/worktrees/<name>`.
fn main_worktree_root(root: &Path) -> Option<PathBuf> {
    let git_directory = validated_git_directory(root).ok()??;
    let worktrees = git_directory.parent()?;
    let common = worktrees.parent()?;
    if !worktrees.ends_with("worktrees") || !common.ends_with(".git") {
        return None;
    }
    Some(common.parent()?.to_path_buf())
}

pub(crate) fn uninstall(request: &McpWorkflowRequest) -> Result<McpUninstallOutput> {
    let binding = resolve_binding(request)?;
    let user_root = match McpScope::User.configuration_root(binding.config.canonical_root()) {
        Ok(home) => Some(home),
        Err(error) if request.scope == McpScope::Project => {
            eprintln!(
                "warning: cannot inspect user-scoped MCP configurations; repository state is retained: {}",
                bounded_line(&format!("{error:#}"), MAX_SAFE_SCAN_ERROR_BYTES)
            );
            None
        }
        Err(error) => return Err(error),
    };
    uninstall_resolved(request, binding, user_root.as_deref())
}

fn uninstall_resolved(
    request: &McpWorkflowRequest,
    binding: Binding,
    user_root: Option<&Path>,
) -> Result<McpUninstallOutput> {
    let _lifecycle = acquire_repository_lifecycle_exclusion(&binding.config)?;
    let roots = ManagedRoots::for_current_host()?;
    let server_name = request.scope.server_name(binding.config.canonical_root())?;
    let config_path = match request.scope {
        McpScope::Project => request
            .host
            .config_path(McpScope::Project, binding.config.canonical_root())?,
        McpScope::User => {
            let home = user_root.context("MCP user scope has no home directory")?;
            let mut path = home.to_path_buf();
            for component in request.host.relative_config_components(McpScope::User) {
                path.push(component);
            }
            path
        }
    };
    preflight_host_ownership(
        request.host,
        request.scope,
        &server_name,
        &binding.config,
        &config_path,
        &roots,
    )?;
    let _state_exclusion = acquire_repository_state_exclusion(&binding.config)?;
    let state_retention = inspect_other_configurations_in_roots(
        request.host,
        request.scope,
        &binding.config,
        &roots,
        user_root,
    );
    let config_changed = remove_host_configuration(
        request.host,
        request.scope,
        &server_name,
        &binding.config,
        &config_path,
        &roots,
    )?;
    if !binding.config.repository_root_seal().matches_live_root() {
        security_bail("repository root changed before repository state cleanup")?;
    }
    let removed_state_files = if state_retention == StateRetention::NotRetained {
        remove_repository_state(&binding.config)?
    } else {
        0
    };
    Ok(McpUninstallOutput {
        root: binding.config.canonical_root().to_path_buf(),
        store: binding.config.store_path().to_path_buf(),
        config: config_path,
        server_name,
        config_changed,
        removed_state_files,
        state_retention,
    })
}

struct Binding {
    config: DepgraphServiceConfig,
}

fn resolve_binding(request: &McpWorkflowRequest) -> Result<Binding> {
    let root = discover_git_repository_root(&request.requested_root)?;
    let store = match &request.explicit_store {
        Some(path) if !path.is_absolute() => {
            security_bail("an explicit MCP Store path must be absolute")?;
            unreachable!()
        }
        Some(path) => path.clone(),
        None => default_store_path(&root)?,
    };
    let config = DepgraphServiceConfig::new(
        &root,
        &store,
        DepgraphCapabilitySet::read_only(),
        DepgraphServiceLimits::default(),
    )
    .context("MCP setup root/Store binding is invalid")?;
    if config.store_path().starts_with(config.canonical_root()) {
        security_bail("the repository-specific Store must be outside the repository")?;
    }
    if !config.repository_root_seal().matches_live_root() {
        security_bail("repository root changed during validation")?;
    }
    Ok(Binding { config })
}

fn discover_git_repository_root(requested: &Path) -> Result<PathBuf> {
    let start = match requested.canonicalize() {
        Ok(start) => start,
        Err(_) => security_bail("the requested MCP setup root is unavailable")?,
    };
    if !start.is_dir() {
        security_bail("the requested MCP setup root is not a directory")?;
    }
    let mut root = None;
    for candidate in start.ancestors() {
        match fs::symlink_metadata(candidate.join(".git")) {
            Ok(_) if valid_git_marker(candidate)? => {
                root = Some(candidate.to_path_buf());
                break;
            }
            Ok(_) => security_bail("the nearest Git marker is invalid or ambiguous")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("MCP setup cannot inspect the Git marker"),
        }
    }
    let Some(root) = root else {
        security_bail("MCP setup requires a directory inside a Git repository")?;
        unreachable!()
    };
    if root.parent().is_none() {
        security_bail("a filesystem root cannot be used as an MCP repository root")?;
    }
    if let Some(home) =
        BaseDirs::new().and_then(|directories| directories.home_dir().canonicalize().ok())
        && root == home
    {
        security_bail("the home directory is too broad for an MCP repository root")?;
    }
    Ok(root)
}

fn valid_git_marker(root: &Path) -> Result<bool> {
    Ok(validated_git_directory(root)?.is_some())
}

fn validated_git_directory(root: &Path) -> Result<Option<PathBuf>> {
    let marker = root.join(".git");
    let metadata = match fs::symlink_metadata(&marker) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("MCP setup cannot inspect the Git marker"),
    };
    if metadata.file_type().is_symlink() {
        return Ok(None);
    }
    let git_directory = if metadata.is_dir() {
        match marker.canonicalize() {
            Ok(directory) => directory,
            Err(_) => return Ok(None),
        }
    } else if metadata.is_file() && metadata.len() <= 4096 {
        let text = fs::read_to_string(&marker).context("Git worktree marker is not UTF-8")?;
        let line = text.strip_suffix('\n').unwrap_or(&text);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some(value) = line.strip_prefix("gitdir: ") else {
            return Ok(None);
        };
        if value.is_empty() || value.contains('\n') || value.contains('\r') {
            return Ok(None);
        }
        let declared = Path::new(value);
        let candidate = if declared.is_absolute() {
            declared.to_path_buf()
        } else {
            root.join(declared)
        };
        match candidate.canonicalize() {
            Ok(candidate) if candidate.is_dir() => candidate,
            _ => return Ok(None),
        }
    } else {
        return Ok(None);
    };
    let head = git_directory.join("HEAD");
    if fs::symlink_metadata(head)
        .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
    {
        Ok(Some(git_directory))
    } else {
        Ok(None)
    }
}

struct ManagedRoots {
    target: &'static str,
    data: PathBuf,
    legacy_cache: PathBuf,
}

impl ManagedRoots {
    fn for_current_host() -> Result<Self> {
        let dirs = ProjectDirs::from("com", "TamaT", "depgraph")
            .context("MCP setup cannot determine the operating system data directories")?;
        let target =
            compiler_pack_host_target().context("MCP setup does not support this host target")?;
        Ok(Self {
            target,
            data: dirs.data_local_dir().to_path_buf(),
            legacy_cache: dirs.cache_dir().to_path_buf(),
        })
    }

    fn current_layout(&self) -> Result<ArtifactLayout> {
        ArtifactLayout::new(&self.data, env!("CARGO_PKG_VERSION"), self.target)
    }
}

#[derive(Clone)]
struct ArtifactLayout {
    version: String,
    target: String,
    tag: String,
    extension: &'static str,
    base: PathBuf,
    target_root: PathBuf,
    package_name: String,
    compiler_name: String,
}

impl ArtifactLayout {
    fn new(base: &Path, version: &str, target: &str) -> Result<Self> {
        if !base.is_absolute() || base.components().any(|part| part == Component::ParentDir) {
            return security_bail("the MCP artifact root must be absolute and free of traversal");
        }
        if !safe_identity(version) || !safe_identity(target) {
            security_bail("release version or target is unsafe for a cache identity")?;
        }
        let extension = if target.ends_with("windows-msvc") {
            "zip"
        } else {
            "tar.gz"
        };
        let base = base.to_path_buf();
        let target_root = base
            .join("mcp")
            .join("artifacts")
            .join(version)
            .join(target);
        Ok(Self {
            version: version.to_owned(),
            target: target.to_owned(),
            tag: format!("v{version}"),
            extension,
            base,
            target_root,
            package_name: format!("depgraph-{version}-{target}"),
            compiler_name: format!("depgraph-compiler-pack-{version}-{target}"),
        })
    }

    fn expected_asset_names(&self) -> Vec<String> {
        vec![
            self.release_archive_name(),
            format!("{}.sha256", self.release_archive_name()),
            self.compiler_archive_name(),
            format!("{}.sha256", self.compiler_archive_name()),
            self.requirement_name(),
            self.evidence_name(),
        ]
    }

    fn release_archive_name(&self) -> String {
        format!("{}.{}", self.package_name, self.extension)
    }

    fn compiler_archive_name(&self) -> String {
        format!("{}.{}", self.compiler_name, self.extension)
    }

    fn requirement_name(&self) -> String {
        format!("{}.requirement.json", self.compiler_name)
    }

    fn evidence_name(&self) -> String {
        format!("release-post-publish-evidence-{}.json", self.tag)
    }

    fn downloads(&self) -> PathBuf {
        self.target_root.join("downloads")
    }

    fn runtime_parent(&self) -> PathBuf {
        self.target_root.join("runtime")
    }

    fn compiler_parent(&self) -> PathBuf {
        self.target_root.join("compiler")
    }

    fn runtime_root(&self) -> PathBuf {
        self.runtime_parent().join(&self.package_name)
    }

    fn compiler_root(&self) -> PathBuf {
        self.compiler_parent().join(&self.compiler_name)
    }

    fn core_path(&self) -> PathBuf {
        self.runtime_root()
            .join("bin")
            .join(executable_name("depgraph"))
    }

    fn mcp_path(&self) -> PathBuf {
        self.runtime_root()
            .join("bin")
            .join(executable_name("depgraph-mcp"))
    }

    fn release_manifest(&self) -> PathBuf {
        self.runtime_root().join("release-manifest.json")
    }

    fn requirement_path(&self) -> PathBuf {
        self.compiler_parent().join(self.requirement_name())
    }

    fn asset_path(&self, name: &str) -> PathBuf {
        if name == self.requirement_name() {
            self.requirement_path()
        } else {
            self.downloads().join(name)
        }
    }

    fn prepare_directories(&mut self) -> Result<()> {
        fs::create_dir_all(&self.base).context("MCP setup cannot create its artifact root")?;
        require_real_directory(&self.base, "artifact root")?;
        self.base = self
            .base
            .canonicalize()
            .context("MCP setup cannot canonicalize its artifact root")?;
        let mut current = self.base.clone();
        for component in ["mcp", "artifacts", &self.version, &self.target] {
            current = ensure_real_child_directory(&current, component)?;
        }
        self.target_root = current;
        for component in ["downloads", "runtime", "compiler"] {
            ensure_real_child_directory(&self.target_root, component)?;
        }
        Ok(())
    }

    fn launch_file_present(&self, path: &Path) -> Result<bool> {
        let mut current = self.base.clone();
        let components = path.strip_prefix(&self.base)?.components();
        for step in std::iter::once(None).chain(components.map(Some)) {
            if let Some(component) = step {
                current.push(component);
            }
            let metadata = match fs::symlink_metadata(&current) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("cannot inspect {}", current.display()));
                }
            };
            if metadata.file_type().is_symlink()
                || (current != path && !metadata.is_dir())
                || (current == path && !metadata.is_file())
            {
                return security_bail(
                    "a managed MCP launch path contains a link or unexpected file type",
                );
            }
        }
        Ok(true)
    }

    fn verify_existing_directories(&self) -> Result<()> {
        let downloads = self.downloads();
        let runtime = self.runtime_parent();
        let compiler = self.compiler_parent();
        for path in [&self.target_root, &downloads, &runtime, &compiler] {
            let metadata = fs::symlink_metadata(path)
                .with_context(|| format!("MCP setup cache {} is missing", path.display()))?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                security_bail("an MCP setup cache component is not a real directory")?;
            }
        }
        Ok(())
    }
}

fn safe_identity(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn ensure_real_child_directory(parent: &Path, component: &str) -> Result<PathBuf> {
    if !safe_identity(component) {
        security_bail("an MCP setup cache component is unsafe")?;
    }
    let child = parent.join(component);
    match fs::create_dir(&child) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("MCP setup cannot create its artifact cache"),
    }
    let metadata = fs::symlink_metadata(&child)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        security_bail("an MCP setup cache component is not a real directory")?;
    }
    child
        .canonicalize()
        .context("MCP setup cannot canonicalize its artifact cache")
}

#[derive(Debug)]
struct RepositoryLifecycleGuard {
    _file: File,
}

fn acquire_repository_lifecycle_exclusion(
    config: &DepgraphServiceConfig,
) -> Result<RepositoryLifecycleGuard> {
    let git_directory = validated_git_directory(config.canonical_root())?
        .context("the repository Git marker changed before MCP lifecycle exclusion")?;
    let lock_path = git_directory.join(".depgraph-mcp-lifecycle.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .context("MCP setup cannot open its repository lifecycle lock")?;
    let file = validate_open_regular_lock(file, &lock_path, "repository lifecycle lock")?;
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => bail!(
            "another MCP setup/update/uninstall is active for this repository; retry after it completes"
        ),
        Err(fs::TryLockError::Error(error)) => {
            return Err(error).context("MCP setup cannot lock its repository lifecycle");
        }
    }
    if !config.repository_root_seal().matches_live_root()
        || validated_git_directory(config.canonical_root())?.as_deref()
            != Some(git_directory.as_path())
    {
        security_bail("repository identity changed while MCP lifecycle exclusion was acquired")?;
    }
    Ok(RepositoryLifecycleGuard { _file: file })
}

struct CacheLock {
    _file: File,
}

impl CacheLock {
    fn acquire(target_root: &Path) -> Result<Self> {
        let path = target_root.join(".setup-lock");
        let file = open_cache_lock(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(fs::TryLockError::WouldBlock) => bail!(
                "another MCP setup/update is using this version/target cache; retry after it completes"
            ),
            Err(fs::TryLockError::Error(error)) => {
                Err(error).context("MCP setup cannot lock its shared artifact cache")
            }
        }
    }
}

#[derive(Debug)]
struct HostConfigurationLock {
    _file: File,
}

impl HostConfigurationLock {
    fn acquire(host: McpHost, scope: McpScope, config_path: &Path) -> Result<Option<Self>> {
        if scope == McpScope::Project {
            return Ok(None);
        }
        let lock_root = prepare_host_configuration_lock_root(host, config_path)?;
        let rendered_path = config_path.as_os_str().to_string_lossy();
        let mut digest = Sha256::new();
        digest.update(b"depgraph-mcp-host-configuration-lock-v1");
        digest.update((rendered_path.len() as u64).to_le_bytes());
        digest.update(rendered_path.as_bytes());
        let path = lock_root.join(format!("{}.lock", hex::encode(digest.finalize())));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .context("MCP setup cannot open its Agent host configuration lock")?;
        let file = validate_open_regular_lock(file, &path, "Agent host configuration lock")?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(fs::TryLockError::WouldBlock) => bail!(
                "another MCP setup/update/uninstall is modifying this Agent host configuration; retry after it completes"
            ),
            Err(fs::TryLockError::Error(error)) => {
                Err(error).context("MCP setup cannot lock its Agent host configuration")
            }
        }
    }
}

fn configuration_root_from_config_path(
    host: McpHost,
    scope: McpScope,
    config_path: &Path,
) -> Result<&Path> {
    let mut current = config_path;
    for expected in host.relative_config_components(scope).iter().rev() {
        if current.file_name() != Some(OsStr::new(*expected)) {
            bail!(
                "{}-scoped {} configuration path does not match its expected layout",
                scope.as_str(),
                host.display_name()
            );
        }
        current = current.parent().with_context(|| {
            format!(
                "{}-scoped {} configuration has no configuration root",
                scope.as_str(),
                host.display_name()
            )
        })?;
    }
    Ok(current)
}

fn prepare_host_configuration_lock_root(host: McpHost, config_path: &Path) -> Result<PathBuf> {
    let home = configuration_root_from_config_path(host, McpScope::User, config_path)?;
    let metadata = fs::symlink_metadata(home)
        .context("MCP setup cannot inspect the user configuration home")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || home.parent().is_none() {
        return security_bail("the user configuration home must be a real bounded directory");
    }
    let current = home
        .canonicalize()
        .context("MCP setup cannot canonicalize the user configuration home")?;
    ensure_real_child_directory(&current, ".depgraph-mcp-locks")
}

fn open_cache_lock(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .context("MCP setup cannot open its shared artifact cache lock")?;
    validate_open_regular_lock(file, path, "shared artifact cache lock")
}

fn validate_open_regular_lock(file: File, path: &Path, description: &str) -> Result<File> {
    let opened = file.metadata()?;
    let linked = fs::symlink_metadata(path)?;
    if !opened.is_file() || linked.file_type().is_symlink() || !linked.is_file() {
        security_bail(&format!(
            "the {description} is not a regular non-symlink file"
        ))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if opened.dev() != linked.dev() || opened.ino() != linked.ino() {
            security_bail(&format!("the {description} changed while it was opened"))?;
        }
    }
    Ok(file)
}

fn executable_name(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

fn security_bail<T>(message: &str) -> Result<T> {
    bail!("MCP setup security policy violation: {message}")
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}

#[derive(Clone)]
struct ReleaseAsset {
    name: String,
    size: u64,
    sha256: String,
    url: String,
}

struct ReleaseMetadata {
    assets: BTreeMap<String, ReleaseAsset>,
}

impl ReleaseMetadata {
    fn asset(&self, name: &str) -> Result<&ReleaseAsset> {
        self.assets
            .get(name)
            .with_context(|| format!("official release has no required asset {name}"))
    }

    fn trusted_evidence_sha256(&self, layout: &ArtifactLayout) -> Result<&str> {
        Ok(&self.asset(&layout.evidence_name())?.sha256)
    }
}

fn fetch_release_metadata(curl: &CurlClient, layout: &ArtifactLayout) -> Result<ReleaseMetadata> {
    let api_url = format!(
        "https://api.github.com/repos/{OFFICIAL_REPOSITORY}/releases/tags/{}",
        layout.tag
    );
    let bytes = curl.get_bytes(&api_url, MAX_GITHUB_RELEASE_API_BYTES)?;
    parse_release_metadata(&bytes, layout)
}

fn parse_release_metadata(bytes: &[u8], layout: &ArtifactLayout) -> Result<ReleaseMetadata> {
    let release: GithubRelease =
        serde_json::from_slice(bytes).context("official GitHub release metadata is invalid")?;
    if release.tag_name != layout.tag || release.draft || release.prerelease {
        security_bail("the selected release is not the exact published stable tag")?;
    }

    let expected = layout
        .expected_asset_names()
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut assets = BTreeMap::new();
    for asset in release.assets {
        if !expected.contains(&asset.name) {
            continue;
        }
        let digest = asset
            .digest
            .as_deref()
            .and_then(|value| value.strip_prefix("sha256:"))
            .context("official GitHub release asset has no SHA-256 digest")?;
        if !valid_sha256(digest) || asset.size == 0 || asset.size > asset_limit(&asset.name) {
            security_bail("official GitHub release asset metadata is outside its bounds")?;
        }
        let expected_url = format!(
            "https://github.com/{OFFICIAL_REPOSITORY}/releases/download/{}/{}",
            layout.tag, asset.name
        );
        if asset.browser_download_url != expected_url {
            security_bail("official GitHub release asset URL is not canonical")?;
        }
        let identity = ReleaseAsset {
            name: asset.name.clone(),
            size: asset.size,
            sha256: digest.to_owned(),
            url: expected_url,
        };
        if assets.insert(asset.name, identity).is_some() {
            security_bail("official GitHub release contains a duplicate required asset")?;
        }
    }
    if assets.keys().cloned().collect::<BTreeSet<_>>() != expected {
        security_bail("official GitHub release is missing a required setup asset")?;
    }
    Ok(ReleaseMetadata { assets })
}

fn asset_limit(name: &str) -> u64 {
    if name.ends_with(".tar.gz") || name.ends_with(".zip") {
        MAX_RELEASE_ARCHIVE_BYTES
    } else if name.ends_with(".sha256") {
        1024
    } else {
        MAX_SMALL_ASSET_BYTES
    }
}

struct CurlClient {
    executable: PathBuf,
    search_path: OsString,
    windows_system_root: Option<OsString>,
    windows_directory: Option<OsString>,
    github_token: Option<String>,
}

impl CurlClient {
    fn discover(repository_root: &Path) -> Result<Self> {
        let executable = find_curl(repository_root)?;
        let parent = executable
            .parent()
            .context("the selected curl executable has no parent")?;
        let search_path = std::env::join_paths([parent])?;
        Ok(Self {
            executable,
            search_path,
            windows_system_root: std::env::var_os("SystemRoot"),
            windows_directory: std::env::var_os("WINDIR"),
            github_token: discover_github_api_token(),
        })
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        command.env_clear().env("PATH", &self.search_path);
        if let Some(value) = &self.windows_system_root {
            command.env("SystemRoot", value);
        }
        if let Some(value) = &self.windows_directory {
            command.env("WINDIR", value);
        }
        command
    }

    fn common_arguments(command: &mut Command, maximum_bytes: u64) {
        command.args([
            "--disable",
            "--fail",
            "--location",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--tlsv1.2",
            "--connect-timeout",
            "30",
            "--retry",
            "3",
            "--retry-all-errors",
            "--max-filesize",
        ]);
        command.arg(maximum_bytes.to_string());
    }

    fn get_bytes(&self, url: &str, maximum_bytes: u64) -> Result<Vec<u8>> {
        let token = self
            .github_token
            .as_deref()
            .filter(|_| is_official_github_release_api_url(url));
        if let Some(token) = token {
            match self.get_bytes_once(url, maximum_bytes, Some(token)) {
                Ok(bytes) => return Ok(bytes),
                Err(authenticated_error) => {
                    if !should_retry_unauthenticated(&authenticated_error.to_string()) {
                        return Err(authenticated_error);
                    }
                    // Fall back to an unauthenticated request in case the caller's
                    // shell carries an expired or repository-scoped GitHub token.
                }
            }
        }
        self.get_bytes_once(url, maximum_bytes, None)
    }

    fn get_bytes_once(
        &self,
        url: &str,
        maximum_bytes: u64,
        github_token: Option<&str>,
    ) -> Result<Vec<u8>> {
        let mut command = self.command();
        Self::common_arguments(&mut command, maximum_bytes);
        let config_stdin = match github_token {
            Some(token) => {
                command.args(["--config", "-"]);
                Some(github_auth_curl_config(token)?)
            }
            None => None,
        };
        command.args([
            "--silent",
            "--header",
            "Accept: application/vnd.github+json",
            "--header",
            "X-GitHub-Api-Version: 2022-11-28",
            "--user-agent",
            "depgraph-mcp-setup",
            url,
        ]);
        command
            .stdin(if config_stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .context("MCP setup could not query the official GitHub release API with curl")?;
        if let Some(config) = config_stdin {
            let mut stdin = child
                .stdin
                .take()
                .context("MCP setup curl stdin pipe was unavailable")?;
            if let Err(error) = stdin.write_all(config.as_bytes())
                && error.kind() != std::io::ErrorKind::BrokenPipe
            {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                return Err(error).context("MCP setup could not pass auth configuration to curl");
            }
            drop(stdin);
        }
        let output = child
            .wait_with_output()
            .context("MCP setup could not wait for curl GitHub release API response")?;
        if !output.status.success() {
            let stderr = redacted_bounded_stderr(&output.stderr, github_token);
            bail!("official GitHub release API request failed: {stderr}");
        }
        if output.stdout.is_empty()
            || u64::try_from(output.stdout.len()).unwrap_or(u64::MAX) > maximum_bytes
        {
            security_bail("official GitHub release API response is outside its byte bound")?;
        }
        Ok(output.stdout)
    }

    fn download(&self, asset: &ReleaseAsset, destination: &Path) -> Result<()> {
        let is_terminal = std::io::stderr().is_terminal();
        let mut command = self.command();
        Self::common_arguments(&mut command, asset.size);
        command
            .args(download_progress_arguments(is_terminal))
            .arg("--output")
            .arg(destination)
            .arg(&asset.url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let status = command.status().with_context(|| {
            format!("MCP setup could not download official asset {}", asset.name)
        })?;
        if !status.success() {
            bail!("official release asset download failed for {}", asset.name);
        }
        if !is_terminal {
            eprintln!(
                "mcp setup: downloaded {} ({} bytes)",
                asset.name, asset.size
            );
        }
        Ok(())
    }
}

fn is_valid_github_api_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_GITHUB_API_TOKEN_BYTES
        && token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
}

fn select_github_api_token(
    gh_token: Option<&OsStr>,
    github_token: Option<&OsStr>,
) -> Option<String> {
    for raw in [gh_token, github_token].into_iter().flatten() {
        let text = raw.to_str()?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        return is_valid_github_api_token(trimmed).then(|| trimmed.to_owned());
    }
    None
}

fn discover_github_api_token() -> Option<String> {
    let gh_token = std::env::var_os("GH_TOKEN");
    let github_token = std::env::var_os("GITHUB_TOKEN");
    select_github_api_token(gh_token.as_deref(), github_token.as_deref())
}

fn is_official_github_release_api_url(url: &str) -> bool {
    let prefix = format!("https://api.github.com/repos/{OFFICIAL_REPOSITORY}/releases/tags/");
    let Some(tag_segment) = url.strip_prefix(&prefix) else {
        return false;
    };
    !tag_segment.is_empty()
        && !tag_segment.contains(['/', '?', '#', '@', '\\', '\r', '\n', '\0'])
        && tag_segment != "."
        && tag_segment != ".."
}

fn github_auth_curl_config(token: &str) -> Result<String> {
    if !is_valid_github_api_token(token) {
        security_bail("GitHub API token contains disallowed characters")?;
    }
    Ok(format!("header = \"Authorization: Bearer {token}\"\n"))
}

fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => text.replace(secret, "[REDACTED]"),
        _ => text.to_owned(),
    }
}

fn redacted_bounded_stderr(bytes: &[u8], secret: Option<&str>) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let redacted = redact_secret(&raw, secret);
    bounded_stderr(redacted.as_bytes())
}

fn should_retry_unauthenticated(message: &str) -> bool {
    message.contains("returned error: 401") || message.contains("returned error: 403")
}

/// A curl progress bar redraws with carriage returns, which floods logs and
/// captured output, so it is shown only when stderr is a terminal.
/// `--show-error` is already a common argument and keeps failures visible.
fn download_progress_arguments(is_terminal: bool) -> &'static [&'static str] {
    if is_terminal {
        &["--progress-bar"]
    } else {
        &["--silent"]
    }
}

fn bounded_stderr(bytes: &[u8]) -> String {
    let length = bytes.len().min(4096);
    String::from_utf8_lossy(&bytes[..length]).trim().to_owned()
}

fn find_curl(repository_root: &Path) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").context("MCP setup requires curl on an absolute PATH")?;
    let binary = if cfg!(windows) { "curl.exe" } else { "curl" };
    for directory in std::env::split_paths(&path) {
        if !directory.is_absolute() {
            continue;
        }
        let Ok(directory) = directory.canonicalize() else {
            continue;
        };
        if directory.starts_with(repository_root) {
            continue;
        }
        let candidate = directory.join(binary);
        let Ok(metadata) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        let Ok(candidate) = candidate.canonicalize() else {
            continue;
        };
        if !candidate.starts_with(repository_root) {
            return Ok(candidate);
        }
    }
    bail!("MCP setup requires a real curl executable outside the repository on an absolute PATH")
}

fn prepare_release_assets(
    curl: &CurlClient,
    layout: &ArtifactLayout,
    release: &ReleaseMetadata,
) -> Result<(usize, usize)> {
    let mut reused = 0_usize;
    let mut downloaded = 0_usize;
    for name in layout.expected_asset_names() {
        let asset = release.asset(&name)?;
        let path = layout.asset_path(&name);
        if verified_cached_asset(&path, asset)? {
            reused += 1;
            continue;
        }
        eprintln!(
            "mcp setup: downloading {} ({} bytes)",
            asset.name, asset.size
        );
        download_asset_atomically(curl, asset, &path)?;
        downloaded += 1;
    }
    Ok((reused, downloaded))
}

fn verify_cached_assets(
    layout: &ArtifactLayout,
    release: &ReleaseMetadata,
    request: &McpWorkflowRequest,
    binding: &DepgraphServiceConfig,
) -> Result<()> {
    for name in layout.expected_asset_names() {
        let asset = release.asset(&name)?;
        if !verified_cached_asset(&layout.asset_path(&name), asset)? {
            bail!(
                "MCP setup asset {} is missing or does not match the official release; rerun {}",
                asset.name,
                repair_hint(request, binding)
            );
        }
    }
    Ok(())
}

fn verified_cached_asset(path: &Path, asset: &ReleaseAsset) -> Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("MCP setup cannot inspect a cached asset"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        security_bail("a cached release asset is not a regular non-symlink file")?;
    }
    if metadata.len() != asset.size {
        return Ok(false);
    }
    Ok(sha256_file(path)? == asset.sha256)
}

fn download_asset_atomically(
    curl: &CurlClient,
    asset: &ReleaseAsset,
    destination: &Path,
) -> Result<()> {
    let parent = destination
        .parent()
        .context("cached release asset has no parent")?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".depgraph-mcp-download-");
    let temporary = builder
        .tempfile_in(parent)
        .context("MCP setup cannot create a temporary asset download")?;
    curl.download(asset, temporary.path())?;
    let metadata = temporary.as_file().metadata()?;
    if metadata.len() != asset.size || sha256_file(temporary.path())? != asset.sha256 {
        security_bail("downloaded release asset differs from GitHub asset metadata")?;
    }
    temporary
        .persist(destination)
        .map(|_| ())
        .map_err(|error| error.error)
        .with_context(|| format!("MCP setup cannot publish cached asset {}", asset.name))
}

fn verify_checksum_sidecars(layout: &ArtifactLayout, release: &ReleaseMetadata) -> Result<()> {
    for archive_name in [
        layout.release_archive_name(),
        layout.compiler_archive_name(),
    ] {
        let archive = release.asset(&archive_name)?;
        let checksum_name = format!("{archive_name}.sha256");
        let checksum_path = layout.asset_path(&checksum_name);
        let expected = format!("{}  {archive_name}\n", archive.sha256);
        if fs::read(&checksum_path)? != expected.as_bytes() {
            security_bail("release checksum sidecar does not attest its selected archive")?;
        }
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut input = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn prepare_extractions(layout: &ArtifactLayout, replace: bool) -> Result<()> {
    let runtime_root = layout.runtime_root();
    if replace || !runtime_root.exists() {
        extract_archive_atomically(
            &layout.asset_path(&layout.release_archive_name()),
            &layout.runtime_parent(),
            &layout.package_name,
            replace,
        )?;
    } else {
        require_real_directory(&runtime_root, "cached runtime")?;
    }

    let compiler_root = layout.compiler_root();
    if replace || !compiler_root.exists() {
        extract_archive_atomically(
            &layout.asset_path(&layout.compiler_archive_name()),
            &layout.compiler_parent(),
            &layout.compiler_name,
            replace,
        )?;
    } else {
        require_real_directory(&compiler_root, "cached compiler pack")?;
    }
    Ok(())
}

fn require_real_directory(path: &Path, description: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("MCP setup {description} is unavailable"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        security_bail("a cached extraction is not a real directory")?;
    }
    Ok(())
}

fn extract_archive_atomically(
    archive: &Path,
    parent: &Path,
    expected_root_name: &str,
    replace: bool,
) -> Result<()> {
    require_real_directory(parent, "extraction parent")?;
    let staging = tempfile::Builder::new()
        .prefix(".depgraph-mcp-extract-")
        .tempdir_in(parent)?;
    if archive.extension() == Some(OsStr::new("zip")) {
        extract_zip(archive, staging.path(), expected_root_name)?;
    } else {
        extract_tar_gz(archive, staging.path(), expected_root_name)?;
    }
    let staged_root = staging.path().join(expected_root_name);
    require_real_directory(&staged_root, "staged extraction")?;
    let destination = parent.join(expected_root_name);
    let destination_exists = fs::symlink_metadata(&destination).is_ok();
    if destination_exists {
        let metadata = fs::symlink_metadata(&destination)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            security_bail("a cached extraction cannot be safely replaced")?;
        }
        if !replace {
            return Ok(());
        }
    }

    let backup = tempfile::Builder::new()
        .prefix(".depgraph-mcp-backup-")
        .tempdir_in(parent)?;
    let backup_path = backup.path().join("previous");
    if destination_exists {
        fs::rename(&destination, &backup_path)
            .context("MCP setup cannot stage the previous cached extraction")?;
    }
    if let Err(error) = fs::rename(&staged_root, &destination) {
        if destination_exists {
            let _ = fs::rename(&backup_path, &destination);
        }
        return Err(error).context("MCP setup cannot publish an extracted release archive");
    }
    Ok(())
}

fn extract_tar_gz(archive: &Path, destination: &Path, expected_root: &str) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(File::open(archive)?);
    let mut archive = tar::Archive::new(decoder);
    let mut entries = 0_usize;
    let mut expanded_bytes = 0_u64;
    let mut seen = BTreeSet::new();
    for entry in archive
        .entries()
        .context("MCP setup cannot read a release tar archive")?
    {
        let mut entry = entry?;
        entries = entries.checked_add(1).context("archive entry overflow")?;
        expanded_bytes = expanded_bytes
            .checked_add(entry.size())
            .context("archive expanded-size overflow")?;
        check_archive_bounds(entries, expanded_bytes)?;
        let relative = safe_archive_path(&entry.path()?, expected_root)?;
        if !seen.insert(relative.clone()) {
            security_bail("release archive contains a duplicate path")?;
        }
        let output = destination.join(&relative);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            create_archive_directory(&output)?;
        } else if kind.is_file() {
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .context("MCP setup cannot create a release archive file")?;
            let copied = std::io::copy(&mut entry, &mut file)?;
            if copied != entry.size() {
                security_bail("release archive file differs from its declared size")?;
            }
            file.flush()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = entry.header().mode()? & 0o777;
                fs::set_permissions(&output, fs::Permissions::from_mode(mode))?;
            }
        } else {
            security_bail("release archive contains a link or special entry")?;
        }
    }
    if entries == 0 || !destination.join(expected_root).is_dir() {
        security_bail("release archive has no expected package root")?;
    }
    Ok(())
}

fn extract_zip(archive: &Path, destination: &Path, expected_root: &str) -> Result<()> {
    let mut archive = zip::ZipArchive::new(File::open(archive)?)
        .context("MCP setup cannot read a release zip archive")?;
    if archive.is_empty() || archive.len() > MAX_RELEASE_ARCHIVE_ENTRIES {
        security_bail("release zip entry count is outside its bound")?;
    }
    let mut expanded_bytes = 0_u64;
    let mut seen = BTreeSet::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        expanded_bytes = expanded_bytes
            .checked_add(entry.size())
            .context("archive expanded-size overflow")?;
        check_archive_bounds(index + 1, expanded_bytes)?;
        if entry.name().contains('\\') {
            security_bail("release zip contains an ambiguous path separator")?;
        }
        let relative = safe_archive_path(Path::new(entry.name()), expected_root)?;
        if !seen.insert(relative.clone()) {
            security_bail("release zip contains a duplicate path")?;
        }
        let unix_file_type = entry.unix_mode().map(|mode| mode & 0o170000);
        if unix_file_type.is_some_and(|file_type| {
            file_type != 0 && file_type != 0o040000 && file_type != 0o100000
        }) {
            security_bail("release zip contains a link or special entry")?;
        }
        let output = destination.join(&relative);
        if entry.is_dir() {
            create_archive_directory(&output)?;
        } else if entry.is_file() {
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)?;
            let copied = std::io::copy(&mut entry, &mut file)?;
            if copied != entry.size() {
                security_bail("release zip file differs from its declared size")?;
            }
            file.flush()?;
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&output, fs::Permissions::from_mode(mode & 0o777))?;
            }
        } else {
            security_bail("release zip contains a link or special entry")?;
        }
    }
    if !destination.join(expected_root).is_dir() {
        security_bail("release zip has no expected package root")?;
    }
    Ok(())
}

fn create_archive_directory(path: &Path) -> Result<()> {
    match fs::create_dir_all(path) {
        Ok(()) => {}
        Err(error) => return Err(error).context("MCP setup cannot create an archive directory"),
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        security_bail("release archive directory is not a real directory")?;
    }
    Ok(())
}

fn check_archive_bounds(entries: usize, expanded_bytes: u64) -> Result<()> {
    if entries > MAX_RELEASE_ARCHIVE_ENTRIES || expanded_bytes > MAX_RELEASE_EXPANDED_BYTES {
        security_bail("release archive exceeds its entry or expanded-size bound")?;
    }
    Ok(())
}

fn safe_archive_path(path: &Path, expected_root: &str) -> Result<PathBuf> {
    if path.is_absolute() {
        security_bail("release archive contains an absolute path")?;
    }
    let mut components = path.components();
    let Some(Component::Normal(root)) = components.next() else {
        security_bail("release archive contains an invalid path")?;
        unreachable!()
    };
    if root != OsStr::new(expected_root) {
        security_bail("release archive contains a path outside its package root")?;
    }
    let mut safe = PathBuf::from(root);
    for component in components {
        let Component::Normal(component) = component else {
            security_bail("release archive contains path traversal")?;
            unreachable!()
        };
        safe.push(component);
    }
    Ok(safe)
}

struct AgentInputPaths {
    release_archive: PathBuf,
    release_checksum: PathBuf,
    release_evidence: PathBuf,
    release_manifest: PathBuf,
    compiler_pack_requirement: PathBuf,
}

impl AgentInputPaths {
    fn new(layout: &ArtifactLayout) -> Self {
        let release_archive_name = layout.release_archive_name();
        Self {
            release_archive: layout.asset_path(&release_archive_name),
            release_checksum: layout.asset_path(&format!("{release_archive_name}.sha256")),
            release_evidence: layout.asset_path(&layout.evidence_name()),
            release_manifest: layout.release_manifest(),
            compiler_pack_requirement: layout.requirement_path(),
        }
    }

    fn request<'a>(
        &'a self,
        host: McpHost,
        binding: &'a Binding,
        release: &'a ReleaseMetadata,
        layout: &ArtifactLayout,
    ) -> Result<AgentConfigRequest<'a>> {
        Ok(AgentConfigRequest {
            root: binding.config.canonical_root(),
            store: binding.config.store_path(),
            release_archive: &self.release_archive,
            release_checksum: &self.release_checksum,
            release_evidence: &self.release_evidence,
            trusted_release_evidence_sha256: release.trusted_evidence_sha256(layout)?,
            release_manifest: &self.release_manifest,
            compiler_pack_requirement: &self.compiler_pack_requirement,
            format: host.agent_format(),
            profile: AgentHostCapabilityProfile::Read,
            acknowledge_privileged_effects: false,
            acknowledge_project_exec_human_confirmation: false,
        })
    }
}

/// Fails before the release download and the safe scan when the scan could
/// not start its Web worker, instead of reporting it after minutes of Rust and
/// Go analysis. Repositories without package.json never start the Web worker
/// and pass without a Node.js runtime.
fn preflight_safe_scan_runtime(root: &Path) -> Result<()> {
    if let Some(runtime) =
        preflight_web_runtime(root).context("MCP setup cannot create a safe snapshot")?
    {
        eprintln!(
            "mcp setup: TypeScript/JavaScript analysis will use Node.js {} ({})",
            runtime.version,
            runtime.node.display()
        );
    }
    Ok(())
}

fn run_safe_scan(core: &Path, release_root: &Path, config: &DepgraphServiceConfig) -> Result<()> {
    eprintln!(
        "mcp setup: creating a safe snapshot for {}",
        config.canonical_root().display()
    );
    let output = Command::new(core)
        .current_dir(release_root)
        .arg("--store")
        .arg(config.store_path())
        .arg("scan")
        .arg(config.canonical_root())
        .arg("--json")
        .env_remove("DEPGRAPH_RUST_WORKER")
        .env_remove("DEPGRAPH_GO_WORKER")
        .env_remove("DEPGRAPH_WEB_WORKER")
        .stdin(Stdio::null())
        .output()
        .context("MCP setup could not start the verified depgraph safe scanner")?;
    let failure = || {
        describe_safe_scan_failure(
            output.status.code(),
            &output.stdout,
            &output.stderr,
            core,
            config.store_path(),
            config.canonical_root(),
        )
    };
    if !output.status.success() {
        bail!("{}", failure());
    }
    let outcome: serde_json::Value = serde_json::from_slice(&output.stdout)
        .context("MCP setup safe scan returned invalid JSON")?;
    if outcome["status"] != "completed" {
        bail!("{}", failure());
    }
    if outcome["coverage"]["project_code_executed"] != false {
        security_bail("safe scan did not produce a completed non-executing snapshot")?;
    }
    if current_snapshot_if_valid(config)?.is_none() {
        security_bail("safe scan did not publish a current snapshot for this root")?;
    }
    Ok(())
}

const MAX_SAFE_SCAN_FAILURE_DIAGNOSTICS: usize = 5;
const MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES: usize = 4096;
const MAX_SAFE_SCAN_ERROR_BYTES: usize = 1024;
const MAX_SAFE_SCAN_DIAGNOSTIC_BYTES: usize = 512;
const TRUNCATION_MARKER: &str = "…";

/// Explains a failed safe scan. `scan --json` reports failures in its stdout
/// outcome (status, error, diagnostics) and often leaves stderr empty, so the
/// outcome is summarized when it parses and raw output tails are shown otherwise.
fn describe_safe_scan_failure(
    status_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    core: &Path,
    store: &Path,
    root: &Path,
) -> String {
    let mut lines = vec![match status_code {
        Some(code) => format!("MCP setup safe scan failed with exit code {code}"),
        None => "MCP setup safe scan failed: the scanner was terminated by a signal".to_owned(),
    }];
    match serde_json::from_slice::<JsonValue>(stdout) {
        Ok(outcome) if outcome.is_object() => describe_safe_scan_outcome(&outcome, &mut lines),
        _ => push_output_tail(&mut lines, "stdout", stdout),
    }
    push_output_tail(&mut lines, "stderr", stderr);
    lines.push(format!(
        "reproduce with: {}",
        safe_scan_reproduction_command(core, store, root, ShellQuoting::current())
    ));
    lines.join("\n")
}

fn describe_safe_scan_outcome(outcome: &JsonValue, lines: &mut Vec<String>) {
    let status = outcome["status"].as_str().unwrap_or("unknown");
    lines.push(format!(
        "status: {}",
        bounded_line(status, MAX_SAFE_SCAN_DIAGNOSTIC_BYTES)
    ));
    if let Some(error) = outcome["error"].as_str() {
        lines.push(format!(
            "error: {}",
            bounded_line(error, MAX_SAFE_SCAN_ERROR_BYTES)
        ));
    }
    let diagnostics = outcome["diagnostics"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if diagnostics.is_empty() {
        return;
    }
    lines.push("diagnostics:".to_owned());
    for diagnostic in diagnostics.iter().take(MAX_SAFE_SCAN_FAILURE_DIAGNOSTICS) {
        lines.push(format!("  - {}", describe_scan_diagnostic(diagnostic)));
    }
    let remaining = diagnostics
        .len()
        .saturating_sub(MAX_SAFE_SCAN_FAILURE_DIAGNOSTICS);
    if remaining > 0 {
        lines.push(format!("  …and {remaining} more"));
    }
}

fn describe_scan_diagnostic(diagnostic: &JsonValue) -> String {
    let field = |name: &str| diagnostic[name].as_str().filter(|value| !value.is_empty());
    let mut summary = format!(
        "{} [{}] {}",
        field("severity").unwrap_or("unknown"),
        field("code").unwrap_or("unknown"),
        field("message").unwrap_or("")
    );
    let location = [("adapter", field("adapter")), ("path", field("path"))]
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| format!("{name}: {value}")))
        .collect::<Vec<_>>();
    if !location.is_empty() {
        summary.push_str(&format!(" ({})", location.join(", ")));
    }
    bounded_line(&summary, MAX_SAFE_SCAN_DIAGNOSTIC_BYTES)
}

fn push_output_tail(lines: &mut Vec<String>, label: &str, bytes: &[u8]) {
    let text = printable_text(&String::from_utf8_lossy(bytes), true);
    let text = text.trim();
    if !text.is_empty() {
        lines.push(format!(
            "{label}: {}",
            bounded_tail(text, MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES)
        ));
    }
}

/// Scan output can carry repository-derived text, so control characters are
/// neutralized before they reach the user's terminal.
fn printable_text(text: &str, keeps_newlines: bool) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() && !(keeps_newlines && character == '\n') {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn bounded_line(text: &str, maximum_bytes: usize) -> String {
    let text = printable_text(text, false);
    if text.len() <= maximum_bytes {
        return text;
    }
    let mut end = maximum_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{TRUNCATION_MARKER}", &text[..end])
}

fn bounded_tail(text: &str, maximum_bytes: usize) -> String {
    if text.len() <= maximum_bytes {
        return text.to_owned();
    }
    let mut start = text.len() - maximum_bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!("{TRUNCATION_MARKER}{}", &text[start..])
}

/// Shell dialect used to render a copyable reproduction command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShellQuoting {
    Posix,
    Windows,
}

impl ShellQuoting {
    fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Posix
        }
    }
}

/// Mirrors the executable and arguments `run_safe_scan` uses (including
/// `--json`) so the rerun prints the same outcome format the failure summary
/// was built from. The verified release binary is named explicitly because the
/// `depgraph` on PATH may be a different version.
fn safe_scan_reproduction_command(
    core: &Path,
    store: &Path,
    root: &Path,
    quoting: ShellQuoting,
) -> String {
    format!(
        "{} --store {} scan {} --json",
        quoted_path_for(&core.to_string_lossy(), quoting),
        quoted_path_for(&store.to_string_lossy(), quoting),
        quoted_path_for(&root.to_string_lossy(), quoting)
    )
}

/// Quotes a path only when it needs quoting, so the common case stays
/// copyable as-is.
fn quoted_path_for(text: &str, quoting: ShellQuoting) -> String {
    let plain_punctuation: &[u8] = match quoting {
        ShellQuoting::Posix => b"/._-+:@,=",
        // `,` `=` `;` are argument separators for cmd.exe builtins and `@`
        // `,` are PowerShell operators, so only path-safe punctuation stays bare.
        ShellQuoting::Windows => b"\\/._-:",
    };
    let is_plain = !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || plain_punctuation.contains(&byte));
    if is_plain {
        return text.to_owned();
    }
    match quoting {
        ShellQuoting::Posix => format!("'{}'", text.replace('\'', r"'\''")),
        ShellQuoting::Windows => windows_double_quoted(text),
    }
}

/// cmd.exe does not group arguments with single quotes, so Windows paths are
/// wrapped in double quotes and parsed by the CRT argument rules. Windows file
/// names cannot contain `"`, but a lossy or synthetic path might; it is escaped
/// as `\"` rather than dropped so the command never silently targets another
/// path. Backslashes are doubled only where they precede a `"` (including the
/// closing quote), since otherwise `C:\dir\` would escape the closing quote.
fn windows_double_quoted(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    let mut pending_backslashes = 0;
    for character in text.chars() {
        match character {
            '\\' => pending_backslashes += 1,
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', pending_backslashes * 2 + 1));
                quoted.push('"');
                pending_backslashes = 0;
            }
            other => {
                quoted.extend(std::iter::repeat_n('\\', pending_backslashes));
                quoted.push(other);
                pending_backslashes = 0;
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', pending_backslashes * 2));
    quoted.push('"');
    quoted
}

fn lifecycle_configuration(host: McpHost, server_name: &str, generated: &str) -> Result<String> {
    if host.is_json() {
        let mut value = parse_json(generated, "generated MCP configuration")?;
        let entry = value
            .as_object_mut()
            .and_then(|root| root.get_mut("mcpServers"))
            .and_then(JsonValue::as_object_mut)
            .and_then(|servers| servers.remove("depgraph"))
            .context("generated MCP configuration has no depgraph entry")?;
        set_json_server_entry(&mut value, server_name, entry)?;
        return serde_json::to_string_pretty(&value)
            .context("generated MCP configuration rendering failed");
    }
    let mut document = parse_edit_toml(generated, "generated MCP configuration")?;
    let mut entry = document
        .get_mut("mcp_servers")
        .and_then(TomlItem::as_table_like_mut)
        .and_then(|servers| servers.remove("depgraph"))
        .context("generated Grok MCP configuration has no depgraph entry")?;
    if host == McpHost::Grok {
        let table = entry
            .as_table_like_mut()
            .context("generated Grok MCP entry must be a TOML table")?;
        table.remove("required");
        table.remove("default_tools_approval_mode");
    }
    set_editable_server_entry(&mut document, server_name, entry)?;
    Ok(document.to_string())
}

fn install_host_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    roots: &ManagedRoots,
    generated: &str,
) -> Result<bool> {
    let _configuration_lock = HostConfigurationLock::acquire(host, scope, config_path)?;
    if host.is_json() {
        install_json_configuration(
            host,
            scope,
            server_name,
            binding,
            config_path,
            roots,
            generated,
        )
    } else {
        install_toml_configuration(
            host,
            scope,
            server_name,
            binding,
            config_path,
            roots,
            generated,
        )
    }
}

fn install_toml_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    roots: &ManagedRoots,
    generated: &str,
) -> Result<bool> {
    let generated_value = parse_toml(generated, "generated MCP configuration")?;
    let desired_value = server_entry(&generated_value, server_name)?.clone();
    let desired_item = editable_server_entry(generated, server_name)?;
    let existing_bytes = read_optional_bounded_config(host, scope, config_path)?;
    let existing = match &existing_bytes {
        Some(bytes) => parse_toml_bytes(bytes, "existing project MCP configuration")?,
        None => toml::Value::Table(toml::Table::new()),
    };
    if let Some(current) = checked_server_entry(&existing, server_name)? {
        if current == &desired_value {
            return Ok(false);
        }
        inspect_owned_launch(
            host,
            toml_entry_layout(
                host,
                current,
                binding.canonical_root(),
                binding.store_path(),
                roots,
            ),
        )?;
    }
    let mut document = match &existing_bytes {
        Some(bytes) => parse_edit_toml_bytes(bytes, "existing project MCP configuration")?,
        None => DocumentMut::new(),
    };
    set_editable_server_entry(&mut document, server_name, desired_item)?;
    let rendered = document.to_string();
    if !binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed before MCP configuration update")?;
    }
    ensure_config_directory(host, scope, binding.canonical_root(), config_path)?;
    atomic_write(host, config_path, rendered.as_bytes())?;
    if !binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed after MCP configuration update")?;
    }
    Ok(true)
}

fn install_json_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    roots: &ManagedRoots,
    generated: &str,
) -> Result<bool> {
    let generated_value = parse_json(generated, "generated MCP configuration")?;
    let desired_value = json_server_entry(&generated_value, server_name)?.clone();
    let existing_bytes = read_optional_bounded_config(host, scope, config_path)?;
    let mut existing = match &existing_bytes {
        Some(bytes) => parse_json_bytes(bytes, "existing project MCP configuration")?,
        None => JsonValue::Object(JsonMap::new()),
    };
    if let Some(current) = checked_json_server_entry(&existing, server_name)? {
        if current == &desired_value {
            return Ok(false);
        }
        inspect_owned_launch(
            host,
            json_entry_layout(
                current,
                binding.canonical_root(),
                binding.store_path(),
                roots,
            ),
        )?;
    }
    set_json_server_entry(&mut existing, server_name, desired_value)?;
    let mut rendered = serde_json::to_vec_pretty(&existing)
        .context("project MCP configuration rendering failed")?;
    rendered.push(b'\n');
    if !binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed before MCP configuration update")?;
    }
    ensure_config_directory(host, scope, binding.canonical_root(), config_path)?;
    atomic_write(host, config_path, &rendered)?;
    if !binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed after MCP configuration update")?;
    }
    Ok(true)
}

fn verify_host_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    config_path: &Path,
    generated: &str,
) -> Result<()> {
    let bytes = read_optional_bounded_config(host, scope, config_path)?.with_context(|| {
        format!(
            "{}-scoped {} configuration is not installed",
            scope.as_str(),
            config_path.display()
        )
    })?;
    let matches = if host.is_json() {
        let existing = parse_json_bytes(&bytes, "existing project MCP configuration")?;
        let generated = parse_json(generated, "generated MCP configuration")?;
        checked_json_server_entry(&existing, server_name)?
            == Some(json_server_entry(&generated, server_name)?)
    } else {
        let existing = parse_toml_bytes(&bytes, "existing project MCP configuration")?;
        let generated = parse_toml(generated, "generated MCP configuration")?;
        checked_server_entry(&existing, server_name)?
            == Some(server_entry(&generated, server_name)?)
    };
    if !matches {
        bail!(
            "{}-scoped {} MCP entry differs from the verified binding; rerun `depgraph mcp update --host {} --scope {}`",
            scope.as_str(),
            host.display_name(),
            host.as_str(),
            scope.as_str()
        );
    }
    Ok(())
}

fn remove_host_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    roots: &ManagedRoots,
) -> Result<bool> {
    let _configuration_lock = HostConfigurationLock::acquire(host, scope, config_path)?;
    if host.is_json() {
        remove_json_configuration(host, scope, server_name, binding, config_path, roots)
    } else {
        remove_toml_configuration(host, scope, server_name, binding, config_path, roots)
    }
}

fn remove_toml_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    roots: &ManagedRoots,
) -> Result<bool> {
    let Some(bytes) = read_optional_bounded_config(host, scope, config_path)? else {
        return Ok(false);
    };
    let existing = parse_toml_bytes(&bytes, "existing project MCP configuration")?;
    let Some(entry) = checked_server_entry(&existing, server_name)? else {
        return Ok(false);
    };
    inspect_owned_launch(
        host,
        toml_entry_layout(
            host,
            entry,
            binding.canonical_root(),
            binding.store_path(),
            roots,
        ),
    )?;
    let mut document = parse_edit_toml_bytes(&bytes, "existing project MCP configuration")?;
    remove_editable_server_entry(&mut document, server_name)?;
    let rendered = document.to_string();
    if !binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed before MCP configuration removal")?;
    }
    atomic_write(host, config_path, rendered.as_bytes())?;
    Ok(true)
}

fn remove_json_configuration(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    roots: &ManagedRoots,
) -> Result<bool> {
    let Some(bytes) = read_optional_bounded_config(host, scope, config_path)? else {
        return Ok(false);
    };
    let mut existing = parse_json_bytes(&bytes, "existing project MCP configuration")?;
    let Some(entry) = checked_json_server_entry(&existing, server_name)? else {
        return Ok(false);
    };
    inspect_owned_launch(
        host,
        json_entry_layout(entry, binding.canonical_root(), binding.store_path(), roots),
    )?;
    remove_json_server_entry(&mut existing, server_name)?;
    let mut rendered = serde_json::to_vec_pretty(&existing)
        .context("project MCP configuration rendering failed")?;
    rendered.push(b'\n');
    if !binding.repository_root_seal().matches_live_root() {
        security_bail("repository root changed before MCP configuration removal")?;
    }
    atomic_write(host, config_path, &rendered)?;
    Ok(true)
}

fn parse_toml(input: &str, description: &str) -> Result<toml::Value> {
    toml::from_str(input).with_context(|| format!("{description} is invalid TOML"))
}

fn parse_toml_bytes(input: &[u8], description: &str) -> Result<toml::Value> {
    let input =
        std::str::from_utf8(input).with_context(|| format!("{description} is not UTF-8"))?;
    parse_toml(input, description)
}

fn parse_json(input: &str, description: &str) -> Result<JsonValue> {
    serde_json::from_str(input).with_context(|| format!("{description} is invalid JSON"))
}

fn parse_json_bytes(input: &[u8], description: &str) -> Result<JsonValue> {
    let input =
        std::str::from_utf8(input).with_context(|| format!("{description} is not UTF-8"))?;
    if input.trim().is_empty() {
        return Ok(JsonValue::Object(JsonMap::new()));
    }
    parse_json(input, description)
}

fn parse_edit_toml(input: &str, description: &str) -> Result<DocumentMut> {
    input
        .parse::<DocumentMut>()
        .with_context(|| format!("{description} is invalid editable TOML"))
}

fn parse_edit_toml_bytes(input: &[u8], description: &str) -> Result<DocumentMut> {
    let input =
        std::str::from_utf8(input).with_context(|| format!("{description} is not UTF-8"))?;
    parse_edit_toml(input, description)
}

fn editable_server_entry(generated: &str, server_name: &str) -> Result<TomlItem> {
    let document = parse_edit_toml(generated, "generated MCP configuration")?;
    let servers = document
        .get("mcp_servers")
        .and_then(TomlItem::as_table_like)
        .context("generated MCP configuration has no mcp_servers table")?;
    let mut entry = servers
        .get(server_name)
        .cloned()
        .with_context(|| format!("generated MCP configuration has no {server_name} entry"))?;
    if let Some(table) = entry.as_table_mut() {
        table.set_position(None);
    }
    Ok(entry)
}

fn server_entry<'a>(value: &'a toml::Value, server_name: &str) -> Result<&'a toml::Value> {
    checked_server_entry(value, server_name)?.with_context(|| {
        format!("generated MCP configuration has no mcp_servers.{server_name} table")
    })
}

fn checked_server_entry<'a>(
    value: &'a toml::Value,
    server_name: &str,
) -> Result<Option<&'a toml::Value>> {
    let root = value
        .as_table()
        .context("project MCP configuration root must be a TOML table")?;
    let Some(servers) = root.get("mcp_servers") else {
        return Ok(None);
    };
    let servers = servers
        .as_table()
        .context("project MCP mcp_servers must be a TOML table")?;
    Ok(servers.get(server_name))
}

fn json_server_entry<'a>(value: &'a JsonValue, server_name: &str) -> Result<&'a JsonValue> {
    checked_json_server_entry(value, server_name)?.with_context(|| {
        format!("generated MCP configuration has no mcpServers.{server_name} object")
    })
}

fn checked_json_server_entry<'a>(
    value: &'a JsonValue,
    server_name: &str,
) -> Result<Option<&'a JsonValue>> {
    let root = value
        .as_object()
        .context("project MCP configuration root must be a JSON object")?;
    let Some(servers) = root.get("mcpServers") else {
        return Ok(None);
    };
    let servers = servers
        .as_object()
        .context("project MCP mcpServers must be a JSON object")?;
    Ok(servers.get(server_name))
}

struct OwnedLaunch {
    layout: ArtifactLayout,
    binary_present: bool,
    requirement_present: bool,
}

// 所有権は生成した設定全体で判定する。欠損は修復できるが、リンクはたどらない。
fn inspect_owned_launch(host: McpHost, layout: Option<ArtifactLayout>) -> Result<OwnedLaunch> {
    let Some(layout) = layout else {
        return security_bail(&format!(
            "the existing {} depgraph entry is not owned by this scoped MCP setup",
            host.display_name()
        ));
    };
    Ok(OwnedLaunch {
        binary_present: layout.launch_file_present(&layout.mcp_path())?,
        requirement_present: layout.launch_file_present(&layout.requirement_path())?,
        layout,
    })
}

fn preflight_host_ownership(
    host: McpHost,
    scope: McpScope,
    server_name: &str,
    binding: &DepgraphServiceConfig,
    path: &Path,
    roots: &ManagedRoots,
) -> Result<Option<OwnedLaunch>> {
    let Some(bytes) = read_optional_bounded_config(host, scope, path)? else {
        return Ok(None);
    };
    let layout = if host.is_json() {
        let existing = parse_json_bytes(&bytes, "existing MCP configuration")?;
        let Some(entry) = checked_json_server_entry(&existing, server_name)? else {
            return Ok(None);
        };
        json_entry_layout(entry, binding.canonical_root(), binding.store_path(), roots)
    } else {
        let existing = parse_toml_bytes(&bytes, "existing MCP configuration")?;
        let Some(entry) = checked_server_entry(&existing, server_name)? else {
            return Ok(None);
        };
        toml_entry_layout(
            host,
            entry,
            binding.canonical_root(),
            binding.store_path(),
            roots,
        )
    };
    inspect_owned_launch(host, layout).map(Some)
}

fn repair_hint(request: &McpWorkflowRequest, binding: &DepgraphServiceConfig) -> String {
    repair_hint_for(request, binding.canonical_root(), ShellQuoting::current())
}

fn powershell_literal(text: &str) -> String {
    let mut literal = String::from("'");
    for ch in text.chars() {
        // PowerShell は曲線の引用符も単一引用符として扱う。
        if matches!(ch, '\'' | '\u{2018}'..='\u{201b}') {
            literal.push(ch);
        }
        literal.push(ch);
    }
    literal.push('\'');
    literal
}

fn repair_hint_for(request: &McpWorkflowRequest, root: &Path, quoting: ShellQuoting) -> String {
    let quote = |path: &Path| match quoting {
        ShellQuoting::Posix => quoted_path_for(&path.to_string_lossy(), quoting),
        ShellQuoting::Windows => powershell_literal(&path.to_string_lossy()),
    };
    let store = request
        .explicit_store
        .as_deref()
        .map(|path| format!(" --store {}", quote(path)))
        .unwrap_or_default();
    let command = format!(
        "depgraph{store} mcp update --host {} --scope {} --root {}",
        request.host.as_str(),
        request.scope.as_str(),
        quote(root)
    );
    match quoting {
        ShellQuoting::Posix => format!("`{command}`"),
        ShellQuoting::Windows => format!("`{command}` (PowerShell)"),
    }
}

fn diagnose_host_launch(
    request: &McpWorkflowRequest,
    binding: &DepgraphServiceConfig,
    config_path: &Path,
    server_name: &str,
    roots: &ManagedRoots,
    current: &ArtifactLayout,
) -> Result<()> {
    let Some(launch) = preflight_host_ownership(
        request.host,
        request.scope,
        server_name,
        binding,
        config_path,
        roots,
    )?
    else {
        bail!(
            "MCP server {server_name} is not installed in {}; run {}",
            config_path.display(),
            repair_hint(request, binding)
        );
    };
    let installed = launch.layout;
    let command = installed.mcp_path();
    let requirement = installed.requirement_path();
    let mut problems = Vec::new();
    if installed.version != current.version {
        problems.push(format!("stale managed version (CLI {})", current.version));
    }
    if !matches_base(&installed.base, &roots.data) {
        problems.push("legacy cache location".to_owned());
    }
    if !launch.binary_present {
        problems.push("missing depgraph-mcp binary".to_owned());
    }
    if !launch.requirement_present {
        problems.push(format!(
            "missing --compiler-pack-requirement {}",
            requirement.display()
        ));
    }
    if !problems.is_empty() {
        bail!(
            "MCP server {server_name} in {} (version {})\ncommand: {}\n{}\nRepair with {}",
            config_path.display(),
            installed.version,
            command.display(),
            problems.join("\n"),
            repair_hint(request, binding)
        );
    }
    Ok(())
}

fn inspect_other_configurations_in_roots(
    removed_host: McpHost,
    removed_scope: McpScope,
    binding: &DepgraphServiceConfig,
    roots: &ManagedRoots,
    user_root: Option<&Path>,
) -> StateRetention {
    let root = binding.canonical_root();
    let mut inspection_failed = false;
    for scope in McpScope::ALL {
        let config_root = match scope {
            McpScope::Project => root,
            McpScope::User => {
                let Some(home) = user_root else {
                    inspection_failed = true;
                    continue;
                };
                home
            }
        };
        let server_name = match scope.server_name(root) {
            Ok(name) => name,
            Err(error) => {
                eprintln!(
                    "warning: cannot derive {}-scoped MCP server name; repository state is retained: {}",
                    scope.as_str(),
                    bounded_line(&format!("{error:#}"), MAX_SAFE_SCAN_ERROR_BYTES)
                );
                inspection_failed = true;
                continue;
            }
        };
        for host in McpHost::ALL {
            if host == removed_host && scope == removed_scope {
                continue;
            }
            let mut path = config_root.to_path_buf();
            for component in host.relative_config_components(scope) {
                path.push(component);
            }
            let contains =
                read_optional_bounded_config(host, scope, &path).and_then(|bytes| match bytes {
                    Some(bytes) => configuration_contains_current_owned_binding(
                        host,
                        &bytes,
                        &server_name,
                        root,
                        binding.store_path(),
                        roots,
                    ),
                    None => Ok(false),
                });
            match contains {
                Ok(false) => {}
                Ok(true) => return StateRetention::OtherEntryRemains,
                Err(error) => {
                    eprintln!(
                        "warning: cannot inspect {}-scoped {} MCP configuration; repository state is retained: {}",
                        scope.as_str(),
                        host.display_name(),
                        bounded_line(&format!("{error:#}"), MAX_SAFE_SCAN_ERROR_BYTES)
                    );
                    inspection_failed = true;
                }
            }
        }
    }
    if inspection_failed {
        StateRetention::InspectionFailed
    } else {
        StateRetention::NotRetained
    }
}

fn configuration_contains_current_owned_binding(
    host: McpHost,
    bytes: &[u8],
    server_name: &str,
    root: &Path,
    store: &Path,
    roots: &ManagedRoots,
) -> Result<bool> {
    if host.is_json() {
        let existing = parse_json_bytes(bytes, "existing MCP configuration")?;
        return Ok(
            checked_json_server_entry(&existing, server_name)?.is_some_and(|entry| {
                json_entry_layout(entry, root, store, roots)
                    .is_some_and(|layout| layout.version == env!("CARGO_PKG_VERSION"))
            }),
        );
    }
    let existing = parse_toml_bytes(bytes, "existing MCP configuration")?;
    Ok(
        checked_server_entry(&existing, server_name)?.is_some_and(|entry| {
            toml_entry_layout(host, entry, root, store, roots)
                .is_some_and(|layout| layout.version == env!("CARGO_PKG_VERSION"))
        }),
    )
}

fn set_editable_server_entry(
    document: &mut DocumentMut,
    server_name: &str,
    entry: TomlItem,
) -> Result<()> {
    let root = document.as_table_mut();
    let servers = root
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut table = TomlTable::new();
            table.set_implicit(true);
            TomlItem::Table(table)
        })
        .as_table_like_mut()
        .context("project MCP mcp_servers must be a TOML table")?;
    servers.insert(server_name, entry);
    Ok(())
}

fn remove_editable_server_entry(document: &mut DocumentMut, server_name: &str) -> Result<()> {
    let servers = document
        .get_mut("mcp_servers")
        .and_then(TomlItem::as_table_like_mut)
        .context("project MCP mcp_servers must be a TOML table")?;
    servers.remove(server_name);
    Ok(())
}

fn set_json_server_entry(value: &mut JsonValue, server_name: &str, entry: JsonValue) -> Result<()> {
    let root = value
        .as_object_mut()
        .context("project MCP configuration root must be a JSON object")?;
    let servers = root
        .entry("mcpServers")
        .or_insert_with(|| JsonValue::Object(JsonMap::new()))
        .as_object_mut()
        .context("project MCP mcpServers must be a JSON object")?;
    servers.insert(server_name.to_owned(), entry);
    Ok(())
}

fn remove_json_server_entry(value: &mut JsonValue, server_name: &str) -> Result<()> {
    let servers = value
        .as_object_mut()
        .and_then(|root| root.get_mut("mcpServers"))
        .and_then(JsonValue::as_object_mut)
        .context("project MCP mcpServers must be a JSON object")?;
    servers.remove(server_name);
    Ok(())
}

fn toml_entry_layout(
    host: McpHost,
    entry: &toml::Value,
    root: &Path,
    store: &Path,
    roots: &ManagedRoots,
) -> Option<ArtifactLayout> {
    let table = entry.as_table()?;
    const CODEX_KEYS: [&str; 5] = [
        "command",
        "args",
        "enabled",
        "required",
        "default_tools_approval_mode",
    ];
    const GROK_KEYS: [&str; 3] = ["command", "args", "enabled"];
    let policy_matches = match host {
        McpHost::Codex => {
            table.len() == CODEX_KEYS.len()
                && CODEX_KEYS.iter().all(|key| table.contains_key(*key))
                && table.get("enabled").and_then(toml::Value::as_bool) == Some(true)
                && table.get("required").and_then(toml::Value::as_bool) == Some(true)
                && table
                    .get("default_tools_approval_mode")
                    .and_then(toml::Value::as_str)
                    == Some("approve")
        }
        McpHost::Grok => {
            table.len() == GROK_KEYS.len()
                && GROK_KEYS.iter().all(|key| table.contains_key(*key))
                && table.get("enabled").and_then(toml::Value::as_bool) == Some(true)
        }
        McpHost::Claude | McpHost::Cursor | McpHost::Antigravity => false,
    };
    if !policy_matches {
        return None;
    }
    let command = table.get("command")?.as_str()?;
    let arguments = table
        .get("args")?
        .as_array()?
        .iter()
        .map(toml::Value::as_str)
        .collect::<Option<Vec<_>>>()?;
    managed_launch_layout(command, &arguments, root, store, roots)
}

fn json_entry_layout(
    entry: &JsonValue,
    root: &Path,
    store: &Path,
    roots: &ManagedRoots,
) -> Option<ArtifactLayout> {
    let object = entry.as_object()?;
    const GENERATED_KEYS: [&str; 2] = ["command", "args"];
    if object.len() != GENERATED_KEYS.len()
        || !GENERATED_KEYS.iter().all(|key| object.contains_key(*key))
    {
        return None;
    }
    let command = object.get("command")?.as_str()?;
    let arguments = object
        .get("args")?
        .as_array()?
        .iter()
        .map(JsonValue::as_str)
        .collect::<Option<Vec<_>>>()?;
    managed_launch_layout(command, &arguments, root, store, roots)
}

fn managed_launch_layout(
    command: &str,
    arguments: &[&str],
    root: &Path,
    store: &Path,
    roots: &ManagedRoots,
) -> Option<ArtifactLayout> {
    let requirement = *arguments.get(7)?;
    let expected = agent_host_launch_arguments(
        AgentHostCapabilityProfile::Read,
        root.to_str()?,
        store.to_str()?,
        requirement,
    );
    if !arguments
        .iter()
        .copied()
        .eq(expected.iter().map(String::as_str))
    {
        return None;
    }
    let command = Path::new(command);
    let requirement = Path::new(requirement);
    // 両方のパスを同じ管理ルート、バージョン、ホストから再構成する。
    [&roots.data, &roots.legacy_cache]
        .into_iter()
        .find_map(|base| {
            managed_layout_under(command, requirement, base, roots.target).or_else(|| {
                let canonical = canonical_managed_base(base)?;
                managed_layout_under(command, requirement, &canonical, roots.target)
            })
        })
}

// 展開時に正規化したパスは、キャッシュ自体が消えた後も照合できるようにする。
fn canonical_managed_base(base: &Path) -> Option<PathBuf> {
    if fs::symlink_metadata(base).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return None;
    }
    for ancestor in base.ancestors() {
        match ancestor.canonicalize() {
            Ok(path) => return Some(path.join(base.strip_prefix(ancestor).ok()?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

fn matches_base(installed: &Path, base: &Path) -> bool {
    installed == base || canonical_managed_base(base).as_deref() == Some(installed)
}

fn managed_layout_under(
    command: &Path,
    requirement: &Path,
    base: &Path,
    target: &str,
) -> Option<ArtifactLayout> {
    let relative = command
        .strip_prefix(base.join("mcp").join("artifacts"))
        .ok()?;
    let Component::Normal(version) = relative.components().next()? else {
        return None;
    };
    let layout = ArtifactLayout::new(base, version.to_str()?, target).ok()?;
    (command.as_os_str() == layout.mcp_path().as_os_str()
        && requirement.as_os_str() == layout.requirement_path().as_os_str())
    .then_some(layout)
}

fn ensure_config_directory(
    host: McpHost,
    scope: McpScope,
    root: &Path,
    config_path: &Path,
) -> Result<PathBuf> {
    let config_root = configuration_root_from_config_path(host, scope, config_path)?;
    let root_metadata = fs::symlink_metadata(config_root).with_context(|| {
        format!(
            "cannot inspect {}-scoped {} configuration root",
            scope.as_str(),
            host.display_name()
        )
    })?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return security_bail(&format!(
            "{}-scoped {} configuration directory must be a real directory",
            scope.as_str(),
            host.display_name()
        ));
    }
    if scope == McpScope::Project
        && config_root != root
        && config_root.canonicalize().ok().as_deref() != Some(root)
    {
        return security_bail(&format!(
            "project-scoped {} configuration must stay under the repository root",
            host.display_name()
        ));
    }
    let components = host.relative_config_components(scope);
    let directory_components = &components[..components.len().saturating_sub(1)];
    if scope == McpScope::Project && directory_components.is_empty() {
        return Ok(root.to_path_buf());
    }
    let mut current = config_root.to_path_buf();
    for component in directory_components {
        current.push(component);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "cannot create {}-scoped {} configuration directory",
                        scope.as_str(),
                        host.display_name()
                    )
                });
            }
        }
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return security_bail(&format!(
                "{}-scoped {} configuration directory must be a real directory",
                scope.as_str(),
                host.display_name()
            ));
        }
    }
    current.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize {}-scoped {} configuration directory",
            scope.as_str(),
            host.display_name()
        )
    })
}

fn read_optional_bounded_config(
    host: McpHost,
    scope: McpScope,
    path: &Path,
) -> Result<Option<Vec<u8>>> {
    let config_root = configuration_root_from_config_path(host, scope, path)?;
    let components = host.relative_config_components(scope);
    let directory_components = &components[..components.len().saturating_sub(1)];
    let mut current_dir = config_root.to_path_buf();
    for step in std::iter::once(None).chain(directory_components.iter().copied().map(Some)) {
        if let Some(component) = step {
            current_dir.push(component);
        }
        match fs::symlink_metadata(&current_dir) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return security_bail(&format!(
                    "{} configuration directory must be a real directory",
                    host.display_name()
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "cannot inspect {} configuration directory",
                        host.display_name()
                    )
                });
            }
        }
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "cannot inspect {} project configuration",
                    host.display_name()
                )
            });
        }
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_HOST_CONFIG_BYTES
    {
        return security_bail(&format!(
            "{} project configuration must be a bounded regular non-symlink file",
            host.display_name()
        ));
    }
    Ok(Some(fs::read(path)?))
}

fn atomic_write(host: McpHost, path: &Path, contents: &[u8]) -> Result<()> {
    let permissions = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return security_bail(&format!(
                "{} project configuration cannot be atomically replaced",
                host.display_name()
            ));
        }
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let parent = path
        .parent()
        .context("project MCP configuration has no parent")?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".depgraph-mcp-config-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let mut temporary = builder.tempfile_in(parent)?;
    if let Some(permissions) = permissions {
        temporary.as_file().set_permissions(permissions)?;
    }
    temporary.as_file_mut().write_all(contents)?;
    temporary.as_file_mut().flush()?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map(|_| ())
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "cannot atomically replace {} project configuration",
                host.display_name()
            )
        })
}

struct RepositoryStateExclusion {
    _operation_runner: OperationRunnerExclusionGuard,
    _store_writer: StoreLockGuard,
}

fn acquire_repository_state_exclusion(
    config: &DepgraphServiceConfig,
) -> Result<RepositoryStateExclusion> {
    let journal = operation_journal_path(config);
    let operation_runner = try_acquire_operation_runner_exclusion(&journal)?
        .context("MCP uninstall cannot run while a durable operation runner is active")?;
    let store_writer = acquire_store_writer_lock(config.store_path())
        .context("MCP uninstall cannot run while a scan, daemon, or Store writer is active")?;
    if !config.repository_root_seal().matches_live_root() {
        security_bail("repository root changed while MCP state exclusion was acquired")?;
    }
    Ok(RepositoryStateExclusion {
        _operation_runner: operation_runner,
        _store_writer: store_writer,
    })
}

fn remove_repository_state(config: &DepgraphServiceConfig) -> Result<usize> {
    let mut removed = 0_usize;
    for candidate in removable_repository_state_paths(config) {
        let metadata = match fs::symlink_metadata(&candidate) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("cannot inspect repository-specific state"),
        };
        if metadata.is_dir() {
            security_bail("repository-specific state path unexpectedly names a directory")?;
        }
        fs::remove_file(&candidate).with_context(|| {
            format!(
                "cannot remove repository-specific MCP state {}",
                candidate.display()
            )
        })?;
        removed += 1;
    }
    Ok(removed)
}

fn removable_repository_state_paths(config: &DepgraphServiceConfig) -> Vec<PathBuf> {
    let store = config.store_path();
    let mut candidates = Vec::new();
    for suffix in [
        "",
        "-wal",
        "-shm",
        "-journal",
        ".daemon-status.json",
        ".daemon-stop",
        ".daemon-stop.lock",
        ".daemon-lock",
    ] {
        candidates.push(with_suffix(store, suffix));
    }
    let journal = with_suffix(store, ".operations.sqlite");
    for suffix in ["", "-wal", "-shm", "-journal"] {
        candidates.push(with_suffix(&journal, suffix));
    }
    candidates
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_roots(base: &Path) -> ManagedRoots {
        ManagedRoots {
            target: compiler_pack_host_target().unwrap(),
            data: base.to_path_buf(),
            legacy_cache: base.join("legacy"),
        }
    }

    fn git_repository() -> tempfile::TempDir {
        let repository = tempfile::tempdir().unwrap();
        fs::create_dir(repository.path().join(".git")).unwrap();
        fs::write(
            repository.path().join(".git/HEAD"),
            b"ref: refs/heads/main\n",
        )
        .unwrap();
        repository
    }

    fn read_binding(root: &Path, store: &Path) -> DepgraphServiceConfig {
        DepgraphServiceConfig::new(
            root,
            store,
            DepgraphCapabilitySet::read_only(),
            DepgraphServiceLimits::default(),
        )
        .unwrap()
    }

    fn codex_entry(base: &Path, root: &Path, store: &Path) -> String {
        let binding = read_binding(root, store);
        let target = compiler_pack_host_target().unwrap();
        let layout = ArtifactLayout::new(base, env!("CARGO_PKG_VERSION"), target).unwrap();
        let command = layout.mcp_path();
        depgraph_agent_contract::render_agent_host_configuration(
            AgentHostFormat::Codex,
            AgentHostCapabilityProfile::Read,
            command.to_str().unwrap(),
            binding.canonical_root().to_str().unwrap(),
            binding.store_path().to_str().unwrap(),
            layout.requirement_path().to_str().unwrap(),
        )
        .unwrap()
    }

    fn host_entry(
        host: McpHost,
        scope: McpScope,
        base: &Path,
        root: &Path,
        store: &Path,
    ) -> (String, String) {
        host_entry_for_version(host, scope, base, env!("CARGO_PKG_VERSION"), root, store)
    }

    fn host_entry_for_version(
        host: McpHost,
        scope: McpScope,
        base: &Path,
        version: &str,
        root: &Path,
        store: &Path,
    ) -> (String, String) {
        let binding = read_binding(root, store);
        let target = compiler_pack_host_target().unwrap();
        let layout = ArtifactLayout::new(base, version, target).unwrap();
        let command = layout.mcp_path();
        let generated = depgraph_agent_contract::render_agent_host_configuration(
            host.agent_format(),
            AgentHostCapabilityProfile::Read,
            command.to_str().unwrap(),
            binding.canonical_root().to_str().unwrap(),
            binding.store_path().to_str().unwrap(),
            layout.requirement_path().to_str().unwrap(),
        )
        .unwrap();
        let server_name = scope.server_name(binding.canonical_root()).unwrap();
        let configuration = lifecycle_configuration(host, &server_name, &generated).unwrap();
        (server_name, configuration)
    }

    #[test]
    fn new_installations_use_local_data_and_recognize_the_legacy_cache() {
        let dirs = ProjectDirs::from("com", "TamaT", "depgraph").unwrap();
        let roots = ManagedRoots::for_current_host().unwrap();
        let layout = roots.current_layout().unwrap();
        assert_eq!(layout.base, dirs.data_local_dir());
        assert_eq!(roots.legacy_cache, dirs.cache_dir());
        assert!(layout.mcp_path().starts_with(dirs.data_local_dir()));
        assert!(layout.requirement_path().starts_with(dirs.data_local_dir()));
    }

    #[test]
    fn missing_legacy_launch_is_diagnosed_repaired_and_removable_for_every_scope() {
        for scope in McpScope::ALL {
            for host in McpHost::ALL {
                let repo = git_repository();
                let home = tempfile::tempdir().unwrap();
                let roots = test_roots(&home.path().join("data"));
                let current = roots.current_layout().unwrap();
                let legacy =
                    ArtifactLayout::new(&roots.legacy_cache, "0.7.2", &current.target).unwrap();
                let request = McpWorkflowRequest {
                    host,
                    scope,
                    requested_root: repo.path().to_path_buf(),
                    explicit_store: Some(home.path().join("custom store.db")),
                };
                let binding = resolve_binding(&request).unwrap().config;
                let root = binding.canonical_root();
                let store = binding.store_path();
                let mut path = match scope {
                    McpScope::Project => root,
                    McpScope::User => home.path(),
                }
                .to_path_buf();
                for part in host.relative_config_components(scope) {
                    path.push(part);
                }
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                let (name, old) =
                    host_entry_for_version(host, scope, &legacy.base, &legacy.version, root, store);
                fs::write(&path, &old).unwrap();
                let diagnose =
                    || diagnose_host_launch(&request, &binding, &path, &name, &roots, &current);
                let message = diagnose().unwrap_err().to_string();
                for part in [
                    path.to_str().unwrap(),
                    &name,
                    "stale managed version",
                    "0.7.2",
                    &current.version,
                    "legacy cache location",
                    "missing depgraph-mcp binary",
                    legacy.mcp_path().to_str().unwrap(),
                    "depgraph --store ",
                    "custom store.db",
                    &format!(
                        "mcp update --host {} --scope {} --root",
                        host.as_str(),
                        scope.as_str()
                    ),
                    root.to_str().unwrap(),
                ] {
                    assert!(message.contains(part), "missing {part} in {message}");
                }
                assert_eq!(fs::read_to_string(&path).unwrap(), old);
                assert!(!roots.data.exists());

                let (_, desired) = host_entry(host, scope, &roots.data, root, store);
                let install = || {
                    install_host_configuration(
                        host, scope, &name, &binding, &path, &roots, &desired,
                    )
                };
                assert!(install().unwrap());
                verify_host_configuration(host, scope, &name, &path, &desired).unwrap();
                assert!(!install().unwrap());
                let message = diagnose().unwrap_err().to_string();
                assert!(message.contains("missing depgraph-mcp binary"));
                assert!(!message.contains("stale managed version"));
                assert!(!message.contains("legacy cache location"));

                fs::create_dir_all(current.mcp_path().parent().unwrap()).unwrap();
                fs::write(current.mcp_path(), b"fixture").unwrap();
                let message = diagnose().unwrap_err().to_string();
                assert!(message.contains("missing --compiler-pack-requirement"));
                assert!(message.contains(current.requirement_path().to_str().unwrap()));
                assert!(!message.contains("missing depgraph-mcp binary"));
                fs::create_dir_all(current.compiler_parent()).unwrap();
                fs::write(current.requirement_path(), b"fixture").unwrap();
                diagnose().unwrap();

                fs::write(&path, old).unwrap();
                assert!(
                    remove_host_configuration(host, scope, &name, &binding, &path, &roots).unwrap()
                );
                assert!(
                    preflight_host_ownership(host, scope, &name, &binding, &path, &roots)
                        .unwrap()
                        .is_none()
                );
                assert!(!roots.legacy_cache.exists());
            }
        }
    }

    #[test]
    fn existing_old_binary_and_current_legacy_location_are_distinct_from_missing_files() {
        let repo = git_repository();
        let state = tempfile::tempdir().unwrap();
        let roots = test_roots(state.path());
        let current = roots.current_layout().unwrap();
        let request = McpWorkflowRequest {
            host: McpHost::Claude,
            scope: McpScope::Project,
            requested_root: repo.path().to_owned(),
            explicit_store: None,
        };
        let binding = resolve_binding(&request).unwrap().config;
        let path = binding.canonical_root().join(".mcp.json");
        for (base, version, reason, retained) in [
            (&roots.data, "0.7.2", "stale managed version", false),
            (
                &roots.legacy_cache,
                current.version.as_str(),
                "legacy cache location",
                true,
            ),
        ] {
            let layout = ArtifactLayout::new(base, version, &current.target).unwrap();
            let (name, config) = host_entry_for_version(
                request.host,
                request.scope,
                base,
                version,
                binding.canonical_root(),
                binding.store_path(),
            );
            fs::write(&path, &config).unwrap();
            for file in [layout.mcp_path(), layout.requirement_path()] {
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                fs::write(file, b"fixture").unwrap();
            }
            let message = diagnose_host_launch(&request, &binding, &path, &name, &roots, &current)
                .unwrap_err()
                .to_string();
            assert!(message.contains(reason), "{message}");
            assert!(!message.contains("missing"), "{message}");
            assert!(message.contains("depgraph mcp update --host claude --scope project --root"));
            assert_eq!(
                configuration_contains_current_owned_binding(
                    request.host,
                    config.as_bytes(),
                    &name,
                    binding.canonical_root(),
                    binding.store_path(),
                    &roots
                )
                .unwrap(),
                retained
            );
        }
    }

    #[test]
    fn legacy_ownership_rejects_foreign_commands_traversal_and_mixed_roots() {
        let repo = git_repository();
        let state = tempfile::tempdir().unwrap();
        let roots = test_roots(&state.path().join("data"));
        let host = McpHost::Claude;
        let scope = McpScope::Project;
        let binding = read_binding(repo.path(), &state.path().join("graph.db"));
        let root = binding.canonical_root();
        let store = binding.store_path();
        let path = host.config_path(scope, root).unwrap();
        let (name, desired) = host_entry(host, scope, &roots.data, root, store);
        let (_, old) =
            host_entry_for_version(host, scope, &roots.legacy_cache, "0.7.2", root, store);
        let legacy = parse_json(&old, "fixture").unwrap();
        let mut foreign = legacy.clone();
        foreign["mcpServers"][&name]["command"] = json!("other-mcp");
        let mut traversal = legacy.clone();
        traversal["mcpServers"][&name]["command"] = json!(
            roots
                .legacy_cache
                .join("mcp/artifacts/../other/depgraph-mcp")
        );
        let mut mixed = legacy;
        let data = ArtifactLayout::new(&roots.data, "0.7.2", compiler_pack_host_target().unwrap())
            .unwrap();
        mixed["mcpServers"][&name]["args"][7] = json!(data.requirement_path());
        let (_, outside) = host_entry_for_version(host, scope, state.path(), "0.7.2", root, store);
        for config in [
            foreign.to_string(),
            traversal.to_string(),
            mixed.to_string(),
            outside,
        ] {
            fs::write(&path, &config).unwrap();
            assert!(preflight_host_ownership(host, scope, &name, &binding, &path, &roots).is_err());
            assert!(
                install_host_configuration(host, scope, &name, &binding, &path, &roots, &desired)
                    .is_err()
            );
            assert!(
                remove_host_configuration(host, scope, &name, &binding, &path, &roots).is_err()
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), config);
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_legacy_launch_cannot_follow_a_symlink() {
        use std::os::unix::fs::symlink;
        let repo = git_repository();
        let state = tempfile::tempdir().unwrap();
        let roots = test_roots(state.path());
        let host = McpHost::Codex;
        let scope = McpScope::Project;
        let binding = read_binding(repo.path(), &state.path().join("graph.db"));
        let root = binding.canonical_root();
        let path = host.config_path(scope, root).unwrap();
        let (name, old) = host_entry_for_version(
            host,
            scope,
            &roots.legacy_cache,
            "0.7.2",
            root,
            binding.store_path(),
        );
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &old).unwrap();
        fs::create_dir(&roots.legacy_cache).unwrap();
        symlink(state.path().join("outside"), roots.legacy_cache.join("mcp")).unwrap();
        assert!(preflight_host_ownership(host, scope, &name, &binding, &path, &roots).is_err());
        assert!(remove_host_configuration(host, scope, &name, &binding, &path, &roots).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
    }

    #[test]
    fn host_scope_paths_and_user_server_names_are_deterministic() {
        let repository = git_repository();
        let root = repository.path().canonicalize().unwrap();
        assert_eq!(
            McpHost::Codex
                .config_path(McpScope::Project, &root)
                .unwrap(),
            root.join(".codex/config.toml")
        );
        assert_eq!(
            McpHost::Claude
                .config_path(McpScope::Project, &root)
                .unwrap(),
            root.join(".mcp.json")
        );
        assert_eq!(
            McpHost::Cursor
                .config_path(McpScope::Project, &root)
                .unwrap(),
            root.join(".cursor/mcp.json")
        );
        assert_eq!(
            McpHost::Grok.config_path(McpScope::Project, &root).unwrap(),
            root.join(".grok/config.toml")
        );
        assert_eq!(
            McpHost::Antigravity
                .config_path(McpScope::Project, &root)
                .unwrap(),
            root.join(".agents/mcp_config.json")
        );

        let home = McpScope::User.configuration_root(&root).unwrap();
        for (host, expected) in [
            (McpHost::Codex, home.join(".codex/config.toml")),
            (McpHost::Claude, home.join(".claude.json")),
            (McpHost::Cursor, home.join(".cursor/mcp.json")),
            (McpHost::Grok, home.join(".grok/config.toml")),
            (
                McpHost::Antigravity,
                home.join(".gemini/config/mcp_config.json"),
            ),
        ] {
            assert_eq!(host.config_path(McpScope::User, &root).unwrap(), expected);
        }
        let first = McpScope::User.server_name(&root).unwrap();
        assert!(first.starts_with("depgraph-"));
        assert_eq!(first.len(), "depgraph-".len() + 16);
        assert_eq!(first, McpScope::User.server_name(&root).unwrap());
        let other = git_repository();
        assert_ne!(
            first,
            McpScope::User
                .server_name(&other.path().canonicalize().unwrap())
                .unwrap()
        );
    }

    #[test]
    fn claude_cursor_grok_and_antigravity_project_configuration_lifecycle_is_safe_and_idempotent() {
        for host in [
            McpHost::Claude,
            McpHost::Cursor,
            McpHost::Grok,
            McpHost::Antigravity,
        ] {
            let repository = git_repository();
            let state = tempfile::tempdir().unwrap();
            let store = state.path().join("graph.db");
            let binding = read_binding(repository.path(), &store);
            let path = host
                .config_path(McpScope::Project, repository.path())
                .unwrap();
            if let Some(parent) = path.parent()
                && parent != repository.path()
            {
                fs::create_dir(parent).unwrap();
            }
            if host.is_json() {
                fs::write(
                    &path,
                    br#"{"keep":"unchanged","mcpServers":{"other":{"command":"other","args":[]}}}"#,
                )
                .unwrap();
            } else {
                fs::write(
                    &path,
                    "# keep Grok settings\ntheme = \"dark\"\n\n[mcp_servers.other]\ncommand = \"other\"\nargs = []\n",
                )
                .unwrap();
            }
            let (server_name, generated) = host_entry(
                host,
                McpScope::Project,
                state.path(),
                repository.path(),
                &store,
            );

            assert!(
                install_host_configuration(
                    host,
                    McpScope::Project,
                    &server_name,
                    &binding,
                    &path,
                    &test_roots(state.path()),
                    &generated,
                )
                .unwrap()
            );
            assert!(
                !install_host_configuration(
                    host,
                    McpScope::Project,
                    &server_name,
                    &binding,
                    &path,
                    &test_roots(state.path()),
                    &generated,
                )
                .unwrap()
            );
            verify_host_configuration(host, McpScope::Project, &server_name, &path, &generated)
                .unwrap();

            if host.is_json() {
                let value = parse_json_bytes(&fs::read(&path).unwrap(), "fixture").unwrap();
                assert_eq!(value["keep"], "unchanged");
                assert_eq!(value["mcpServers"]["other"]["command"], "other");
                assert_eq!(
                    value["mcpServers"][&server_name].as_object().unwrap().len(),
                    2
                );
            } else {
                let bytes = fs::read(&path).unwrap();
                let text = std::str::from_utf8(&bytes).unwrap();
                assert!(text.contains("# keep Grok settings"));
                let value = parse_toml_bytes(&bytes, "fixture").unwrap();
                assert_eq!(value["theme"].as_str(), Some("dark"));
                assert_eq!(
                    value["mcp_servers"]["other"]["command"].as_str(),
                    Some("other")
                );
                assert_eq!(
                    value["mcp_servers"][&server_name].as_table().unwrap().len(),
                    3
                );
            }

            assert!(
                remove_host_configuration(
                    host,
                    McpScope::Project,
                    &server_name,
                    &binding,
                    &path,
                    &test_roots(state.path()),
                )
                .unwrap()
            );
            if host.is_json() {
                let value = parse_json_bytes(&fs::read(&path).unwrap(), "fixture").unwrap();
                assert!(
                    checked_json_server_entry(&value, &server_name)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(value["mcpServers"]["other"]["command"], "other");
            } else {
                let value = parse_toml_bytes(&fs::read(&path).unwrap(), "fixture").unwrap();
                assert!(
                    checked_server_entry(&value, &server_name)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(
                    value["mcp_servers"]["other"]["command"].as_str(),
                    Some("other")
                );
            }
        }
    }

    #[test]
    fn user_scope_keeps_repository_specific_entries_side_by_side() {
        for host in McpHost::ALL {
            let configuration_home = tempfile::tempdir().unwrap();
            let config_path = match host {
                McpHost::Codex => configuration_home.path().join(".codex/config.toml"),
                McpHost::Claude => configuration_home.path().join(".claude.json"),
                McpHost::Cursor => configuration_home.path().join(".cursor/mcp.json"),
                McpHost::Grok => configuration_home.path().join(".grok/config.toml"),
                McpHost::Antigravity => configuration_home
                    .path()
                    .join(".gemini/config/mcp_config.json"),
            };
            let cache = tempfile::tempdir().unwrap();
            let first_repository = git_repository();
            let second_repository = git_repository();
            let first_store = cache.path().join("first.db");
            let second_store = cache.path().join("second.db");
            let first_binding = read_binding(first_repository.path(), &first_store);
            let second_binding = read_binding(second_repository.path(), &second_store);
            let (first_name, first_configuration) = host_entry(
                host,
                McpScope::User,
                cache.path(),
                first_repository.path(),
                &first_store,
            );
            let (second_name, second_configuration) = host_entry(
                host,
                McpScope::User,
                cache.path(),
                second_repository.path(),
                &second_store,
            );
            assert_ne!(first_name, second_name);

            assert!(
                install_host_configuration(
                    host,
                    McpScope::User,
                    &first_name,
                    &first_binding,
                    &config_path,
                    &test_roots(cache.path()),
                    &first_configuration,
                )
                .unwrap()
            );
            assert!(
                install_host_configuration(
                    host,
                    McpScope::User,
                    &second_name,
                    &second_binding,
                    &config_path,
                    &test_roots(cache.path()),
                    &second_configuration,
                )
                .unwrap()
            );
            verify_host_configuration(
                host,
                McpScope::User,
                &first_name,
                &config_path,
                &first_configuration,
            )
            .unwrap();
            verify_host_configuration(
                host,
                McpScope::User,
                &second_name,
                &config_path,
                &second_configuration,
            )
            .unwrap();

            assert!(
                remove_host_configuration(
                    host,
                    McpScope::User,
                    &first_name,
                    &first_binding,
                    &config_path,
                    &test_roots(cache.path()),
                )
                .unwrap()
            );
            verify_host_configuration(
                host,
                McpScope::User,
                &second_name,
                &config_path,
                &second_configuration,
            )
            .unwrap();
            let first_absent = if host.is_json() {
                let value = parse_json_bytes(&fs::read(&config_path).unwrap(), "fixture").unwrap();
                checked_json_server_entry(&value, &first_name)
                    .unwrap()
                    .is_none()
            } else {
                let value = parse_toml_bytes(&fs::read(&config_path).unwrap(), "fixture").unwrap();
                checked_server_entry(&value, &first_name).unwrap().is_none()
            };
            assert!(first_absent);
        }
    }

    #[test]
    fn state_retention_requires_a_current_owned_launch_tuple() {
        for host in McpHost::ALL {
            let repository = git_repository();
            let cache = tempfile::tempdir().unwrap();
            let store = cache.path().join("graph.db");
            let binding = read_binding(repository.path(), &store);
            let (server_name, configuration) = host_entry(
                host,
                McpScope::Project,
                cache.path(),
                binding.canonical_root(),
                binding.store_path(),
            );
            assert!(
                configuration_contains_current_owned_binding(
                    host,
                    configuration.as_bytes(),
                    &server_name,
                    binding.canonical_root(),
                    binding.store_path(),
                    &test_roots(cache.path()),
                )
                .unwrap()
            );

            let (_, stale_configuration) = host_entry_for_version(
                host,
                McpScope::Project,
                cache.path(),
                "0.0.0",
                binding.canonical_root(),
                binding.store_path(),
            );
            let stale_is_owned = if host.is_json() {
                let value = parse_json(&stale_configuration, "fixture").unwrap();
                json_entry_layout(
                    json_server_entry(&value, &server_name).unwrap(),
                    binding.canonical_root(),
                    binding.store_path(),
                    &test_roots(cache.path()),
                )
            } else {
                let value = parse_toml(&stale_configuration, "fixture").unwrap();
                toml_entry_layout(
                    host,
                    server_entry(&value, &server_name).unwrap(),
                    binding.canonical_root(),
                    binding.store_path(),
                    &test_roots(cache.path()),
                )
            };
            assert!(stale_is_owned.is_some());
            assert!(
                !configuration_contains_current_owned_binding(
                    host,
                    stale_configuration.as_bytes(),
                    &server_name,
                    binding.canonical_root(),
                    binding.store_path(),
                    &test_roots(cache.path()),
                )
                .unwrap()
            );

            let tampered = if host.is_json() {
                let mut value = parse_json(&configuration, "fixture").unwrap();
                value["mcpServers"][&server_name]["command"] = JsonValue::String("other".into());
                serde_json::to_vec(&value).unwrap()
            } else {
                let mut value = parse_toml(&configuration, "fixture").unwrap();
                value["mcp_servers"][&server_name]["command"] = toml::Value::String("other".into());
                toml::to_string(&value).unwrap().into_bytes()
            };
            assert!(
                !configuration_contains_current_owned_binding(
                    host,
                    &tampered,
                    &server_name,
                    binding.canonical_root(),
                    binding.store_path(),
                    &test_roots(cache.path()),
                )
                .unwrap()
            );
        }
    }

    #[test]
    fn repository_discovery_uses_the_nearest_canonical_git_root() {
        let repository = git_repository();
        let nested = repository.path().join("packages/example/src");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(
            discover_git_repository_root(&nested).unwrap(),
            repository.path().canonicalize().unwrap()
        );

        let outside = tempfile::tempdir().unwrap();
        let error = discover_git_repository_root(outside.path()).unwrap_err();
        assert!(error.to_string().contains("Git repository"));
    }

    #[test]
    fn worktree_git_file_is_validated_without_running_project_code() {
        let common = tempfile::tempdir().unwrap();
        fs::write(common.path().join("HEAD"), b"ref: refs/heads/worktree\n").unwrap();
        let checkout = tempfile::tempdir().unwrap();
        fs::write(
            checkout.path().join(".git"),
            format!("gitdir: {}\n", common.path().display()),
        )
        .unwrap();
        assert!(valid_git_marker(checkout.path()).unwrap());

        fs::write(checkout.path().join(".git"), "gitdir: ../missing\n").unwrap();
        assert!(!valid_git_marker(checkout.path()).unwrap());
    }

    #[test]
    fn project_hints_name_the_trust_that_the_host_requires() {
        for host in [McpHost::Codex, McpHost::Grok, McpHost::Antigravity] {
            let project = host.activation_hint(McpScope::Project);
            assert!(project.starts_with("trust this "), "{project}");
            let user = host.activation_hint(McpScope::User);
            assert!(!user.contains("trust"), "{user}");
        }
    }

    #[test]
    fn codex_trust_is_read_from_the_user_configuration() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        let (main, linked) = (base.join("main"), base.join("linked"));
        let git = main.join(".git/worktrees/linked");
        fs::create_dir_all(&git).unwrap();
        fs::create_dir(&linked).unwrap();
        for directory in [&git, &main.join(".git")] {
            fs::write(directory.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        }
        fs::write(linked.join(".git"), format!("gitdir: {}\n", git.display())).unwrap();
        let configuration = base.join("config.toml");
        let hint = |entries: &[(&Path, &str)], root: &Path| {
            let mut document = DocumentMut::new();
            for (folder, level) in entries {
                let folder = folder.to_str().unwrap();
                document["projects"][folder]["trust_level"] = toml_edit::value(*level);
            }
            fs::write(&configuration, document.to_string()).unwrap();
            codex_trust_hint(&configuration, root)
        };

        assert_eq!(hint(&[(&main, "trusted")], &main), None);
        assert_eq!(hint(&[(&main, "trusted")], &linked), None);
        assert_eq!(hint(&[(&linked, "trusted")], &linked), None);
        for (entries, root) in [
            (vec![], &main),
            (vec![(main.as_path(), "untrusted")], &main),
            (
                vec![(main.as_path(), "trusted"), (linked.as_path(), "untrusted")],
                &linked,
            ),
            // Trust in a parent folder does not reach the repository.
            (vec![(base.as_path(), "trusted")], &main),
            (vec![(linked.as_path(), "trusted")], &main),
        ] {
            let hint = hint(&entries, root).expect("the repository is not trusted");
            assert!(hint.contains(" does not mark "));
        }

        fs::write(&configuration, "not toml").unwrap();
        let unreadable = codex_trust_hint(&configuration, &main).expect("trust is unknown");
        assert!(unreadable.starts_with("cannot read "), "{unreadable}");
        fs::remove_file(&configuration).unwrap();
        let absent = codex_trust_hint(&configuration, &main).expect("nothing is trusted");
        assert!(absent.contains(" does not mark "));
    }

    #[test]
    fn an_invalid_nearest_git_marker_cannot_fall_back_to_a_parent_repository() {
        let repository = git_repository();
        let nested = repository.path().join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join(".git"), b"not a worktree marker\n").unwrap();
        let error = discover_git_repository_root(&nested).unwrap_err();
        assert!(error.to_string().contains("nearest Git marker"));
    }

    #[test]
    fn cache_lock_recovers_after_the_previous_owner_exits() {
        let cache = tempfile::tempdir().unwrap();
        fs::write(cache.path().join(".setup-lock"), b"stale lock contents").unwrap();
        let lock = CacheLock::acquire(cache.path()).unwrap();
        assert!(CacheLock::acquire(cache.path()).is_err());
        drop(lock);
        CacheLock::acquire(cache.path()).unwrap();
    }

    #[test]
    fn host_configuration_lock_serializes_a_shared_user_file() {
        let configuration_home = tempfile::tempdir().unwrap();
        let shared = configuration_home.path().join(".cursor/mcp.json");
        let other = configuration_home.path().join(".claude.json");
        let nested = configuration_home
            .path()
            .join(".gemini/config/mcp_config.json");

        let lock = HostConfigurationLock::acquire(McpHost::Cursor, McpScope::User, &shared)
            .unwrap()
            .unwrap();
        let error =
            HostConfigurationLock::acquire(McpHost::Cursor, McpScope::User, &shared).unwrap_err();
        assert!(error.to_string().contains("Agent host configuration"));
        HostConfigurationLock::acquire(McpHost::Claude, McpScope::User, &other).unwrap();
        let nested_lock =
            HostConfigurationLock::acquire(McpHost::Antigravity, McpScope::User, &nested)
                .unwrap()
                .unwrap();
        let nested_error =
            HostConfigurationLock::acquire(McpHost::Antigravity, McpScope::User, &nested)
                .unwrap_err();
        assert!(
            nested_error
                .to_string()
                .contains("Agent host configuration")
        );

        drop(lock);
        drop(nested_lock);
        HostConfigurationLock::acquire(McpHost::Cursor, McpScope::User, &shared).unwrap();
        HostConfigurationLock::acquire(McpHost::Antigravity, McpScope::User, &nested).unwrap();
    }

    #[test]
    fn artifact_layout_is_shared_by_version_and_target_but_stores_are_repository_scoped() {
        let cache = tempfile::tempdir().unwrap();
        let layout =
            ArtifactLayout::new(cache.path(), "0.6.0", "x86_64-unknown-linux-gnu").unwrap();
        let first = git_repository();
        let second = git_repository();
        assert_eq!(
            layout.target_root,
            ArtifactLayout::new(cache.path(), "0.6.0", "x86_64-unknown-linux-gnu")
                .unwrap()
                .target_root
        );
        assert_ne!(
            default_store_path(first.path()).unwrap(),
            default_store_path(second.path()).unwrap()
        );
    }

    #[test]
    fn github_metadata_closes_the_exact_setup_asset_set() {
        let cache = tempfile::tempdir().unwrap();
        let layout =
            ArtifactLayout::new(cache.path(), "0.6.0", "x86_64-unknown-linux-gnu").unwrap();
        let assets = layout
            .expected_asset_names()
            .into_iter()
            .map(|name| {
                json!({
                    "name":name,
                    "size":128,
                    "digest":format!("sha256:{}", "a".repeat(64)),
                    "browser_download_url":format!(
                        "https://github.com/{OFFICIAL_REPOSITORY}/releases/download/{}/{}",
                        layout.tag,
                        name
                    )
                })
            })
            .collect::<Vec<_>>();
        let release = serde_json::to_vec(&json!({
            "tag_name":layout.tag,
            "draft":false,
            "prerelease":false,
            "assets":assets
        }))
        .unwrap();
        let parsed = parse_release_metadata(&release, &layout).unwrap();
        assert_eq!(parsed.assets.len(), 6);

        let mut missing: serde_json::Value = serde_json::from_slice(&release).unwrap();
        missing["assets"].as_array_mut().unwrap().pop();
        assert!(parse_release_metadata(&serde_json::to_vec(&missing).unwrap(), &layout).is_err());
    }

    #[test]
    fn archive_paths_reject_traversal_and_cross_package_entries() {
        assert_eq!(
            safe_archive_path(
                Path::new("depgraph-0.6.0-target/bin/depgraph"),
                "depgraph-0.6.0-target"
            )
            .unwrap(),
            Path::new("depgraph-0.6.0-target/bin/depgraph")
        );
        for unsafe_path in [
            "../outside",
            "/absolute",
            "depgraph-0.6.0-target/../outside",
            "other-package/bin/depgraph",
        ] {
            assert!(
                safe_archive_path(Path::new(unsafe_path), "depgraph-0.6.0-target").is_err(),
                "{unsafe_path}"
            );
        }
    }

    #[test]
    fn tar_extraction_materializes_a_bounded_package_tree() {
        let temporary = tempfile::tempdir().unwrap();
        let archive_path = temporary.path().join("package.tar.gz");
        let package_root = "depgraph-0.6.0-target";
        {
            let archive_file = File::create(&archive_path).unwrap();
            let encoder =
                flate2::write::GzEncoder::new(archive_file, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);

            let mut directory = tar::Header::new_gnu();
            directory.set_entry_type(tar::EntryType::Directory);
            directory.set_size(0);
            directory.set_mode(0o755);
            directory.set_cksum();
            builder
                .append_data(&mut directory, package_root, std::io::empty())
                .unwrap();

            let contents = b"verified runtime";
            let mut file = tar::Header::new_gnu();
            file.set_size(contents.len() as u64);
            file.set_mode(0o755);
            file.set_cksum();
            builder
                .append_data(
                    &mut file,
                    format!("{package_root}/bin/depgraph"),
                    &contents[..],
                )
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let extracted = temporary.path().join("extracted");
        fs::create_dir(&extracted).unwrap();
        extract_tar_gz(&archive_path, &extracted, package_root).unwrap();
        assert_eq!(
            fs::read(extracted.join(package_root).join("bin/depgraph")).unwrap(),
            b"verified runtime"
        );
    }

    #[test]
    fn codex_merge_is_idempotent_and_preserves_unrelated_settings() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        let codex = repository.path().join(".codex");
        fs::create_dir(&codex).unwrap();
        let path = codex.join("config.toml");
        let original = "# keep project model\nmodel = \"gpt-5\" # keep inline model note\n\n# keep unrelated server notes\n[mcp_servers.other]\ncommand = \"other\" # keep inline server note\nargs = []\n";
        fs::write(&path, original).unwrap();
        let generated = codex_entry(state.path(), repository.path(), &store);

        assert!(
            install_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
                &generated,
            )
            .unwrap()
        );
        assert!(
            !install_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
                &generated,
            )
            .unwrap()
        );
        verify_host_configuration(
            McpHost::Codex,
            McpScope::Project,
            "depgraph",
            &path,
            &generated,
        )
        .unwrap();
        let merged_bytes = fs::read(&path).unwrap();
        let merged_text = std::str::from_utf8(&merged_bytes).unwrap();
        for preserved in [
            "# keep project model",
            "model = \"gpt-5\" # keep inline model note",
            "# keep unrelated server notes",
            "command = \"other\" # keep inline server note",
        ] {
            assert!(merged_text.contains(preserved), "missing {preserved}");
        }
        let merged = parse_toml_bytes(&merged_bytes, "fixture").unwrap();
        assert_eq!(merged["model"].as_str(), Some("gpt-5"));
        assert_eq!(
            merged["mcp_servers"]["other"]["command"].as_str(),
            Some("other")
        );

        assert!(
            remove_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
            )
            .unwrap()
        );
        let removed_bytes = fs::read(&path).unwrap();
        let removed_text = std::str::from_utf8(&removed_bytes).unwrap();
        for preserved in [
            "# keep project model",
            "model = \"gpt-5\" # keep inline model note",
            "# keep unrelated server notes",
            "command = \"other\" # keep inline server note",
        ] {
            assert!(removed_text.contains(preserved), "missing {preserved}");
        }
        let removed = parse_toml_bytes(&removed_bytes, "fixture").unwrap();
        assert!(
            checked_server_entry(&removed, "depgraph")
                .unwrap()
                .is_none()
        );
        assert_eq!(removed["model"].as_str(), Some("gpt-5"));
        assert_eq!(
            removed["mcp_servers"]["other"]["command"].as_str(),
            Some("other")
        );
    }

    #[test]
    fn codex_merge_does_not_replace_an_entry_owned_by_another_binding() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let other_store = state.path().join("other.db");
        let binding = read_binding(repository.path(), &store);
        let codex = repository.path().join(".codex");
        fs::create_dir(&codex).unwrap();
        let path = codex.join("config.toml");
        let existing = codex_entry(state.path(), repository.path(), &other_store);
        fs::write(&path, &existing).unwrap();

        let error = install_host_configuration(
            McpHost::Codex,
            McpScope::Project,
            "depgraph",
            &binding,
            &path,
            &test_roots(state.path()),
            &codex_entry(state.path(), repository.path(), &store),
        )
        .unwrap_err();
        assert!(error.to_string().contains("is not owned"));
        assert_eq!(fs::read_to_string(path).unwrap(), existing);
    }

    #[test]
    fn codex_lifecycle_rejects_same_binding_with_a_modified_launch_tuple() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        let codex = repository.path().join(".codex");
        fs::create_dir(&codex).unwrap();
        let path = codex.join("config.toml");
        let desired = codex_entry(state.path(), repository.path(), &store);
        let generated = parse_toml(&desired, "fixture").unwrap();

        let mut alternate_command = generated.clone();
        alternate_command["mcp_servers"]["depgraph"]["command"] = toml::Value::String(
            state
                .path()
                .join("manual")
                .join(executable_name("depgraph-mcp"))
                .to_string_lossy()
                .into_owned(),
        );

        let mut extra_capability = generated.clone();
        extra_capability["mcp_servers"]["depgraph"]["args"]
            .as_array_mut()
            .unwrap()
            .extend([
                toml::Value::String("--capability".to_owned()),
                toml::Value::String("store-write".to_owned()),
            ]);

        let mut alternate_requirement = generated.clone();
        alternate_requirement["mcp_servers"]["depgraph"]["args"]
            .as_array_mut()
            .unwrap()[7] = toml::Value::String(
            state
                .path()
                .join("manual.requirement.json")
                .to_string_lossy()
                .into_owned(),
        );

        let mut additional_setting = generated;
        additional_setting["mcp_servers"]["depgraph"]
            .as_table_mut()
            .unwrap()
            .insert("env".to_owned(), toml::Value::Table(toml::Table::new()));

        for modified in [
            alternate_command,
            extra_capability,
            alternate_requirement,
            additional_setting,
        ] {
            let existing = toml::to_string(&modified).unwrap();
            fs::write(&path, &existing).unwrap();

            let install_error = install_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
                &desired,
            )
            .unwrap_err();
            assert!(install_error.to_string().contains("is not owned"));
            assert_eq!(fs::read_to_string(&path).unwrap(), existing);

            let remove_error = remove_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
            )
            .unwrap_err();
            assert!(remove_error.to_string().contains("is not owned"));
            assert_eq!(fs::read_to_string(&path).unwrap(), existing);
        }
    }

    #[test]
    fn codex_merge_preserves_an_unrelated_inline_server_table() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        let codex = repository.path().join(".codex");
        fs::create_dir(&codex).unwrap();
        let path = codex.join("config.toml");
        let original = "mcp_servers = { other = { command = \"other\", args = [] } } # keep inline server table\n";
        fs::write(&path, original).unwrap();
        let generated = codex_entry(state.path(), repository.path(), &store);

        assert!(
            install_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
                &generated,
            )
            .unwrap()
        );
        verify_host_configuration(
            McpHost::Codex,
            McpScope::Project,
            "depgraph",
            &path,
            &generated,
        )
        .unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("# keep inline server table")
        );

        assert!(
            remove_host_configuration(
                McpHost::Codex,
                McpScope::Project,
                "depgraph",
                &binding,
                &path,
                &test_roots(state.path()),
            )
            .unwrap()
        );
        let removed = fs::read_to_string(&path).unwrap();
        assert!(removed.contains("# keep inline server table"));
        let parsed = parse_toml(&removed, "fixture").unwrap();
        assert_eq!(
            parsed["mcp_servers"]["other"]["command"].as_str(),
            Some("other")
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_codex_directory_is_rejected_without_touching_its_target() {
        use std::os::unix::fs::symlink;

        let repository = git_repository();
        let outside = tempfile::tempdir().unwrap();
        let outside_config = outside.path().join("config.toml");
        fs::write(&outside_config, "secret = \"unchanged\"\n").unwrap();
        symlink(outside.path(), repository.path().join(".codex")).unwrap();
        let error = read_optional_bounded_config(
            McpHost::Codex,
            McpScope::Project,
            &McpHost::Codex
                .config_path(McpScope::Project, repository.path())
                .unwrap(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("real directory"));
        assert_eq!(
            fs::read_to_string(outside_config).unwrap(),
            "secret = \"unchanged\"\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_claude_cursor_grok_and_antigravity_configs_are_rejected() {
        use std::os::unix::fs::symlink;

        for host in [
            McpHost::Claude,
            McpHost::Cursor,
            McpHost::Grok,
            McpHost::Antigravity,
        ] {
            let repository = git_repository();
            let outside = tempfile::tempdir().unwrap();
            let outside_config = outside.path().join("config");
            fs::write(&outside_config, b"unchanged").unwrap();
            let path = host
                .config_path(McpScope::Project, repository.path())
                .unwrap();
            if host == McpHost::Claude {
                symlink(&outside_config, &path).unwrap();
            } else {
                symlink(outside.path(), path.parent().unwrap()).unwrap();
            }
            assert!(read_optional_bounded_config(host, McpScope::Project, &path).is_err());
            assert_eq!(fs::read(&outside_config).unwrap(), b"unchanged");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_nested_antigravity_user_directories_are_rejected_at_every_level() {
        use std::os::unix::fs::symlink;

        // Case 1: `~/.gemini` itself is a symlink to an external directory containing a real `config/`.
        {
            let home = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let outside_config_dir = outside.path().join("config");
            fs::create_dir(&outside_config_dir).unwrap();
            let outside_config = outside_config_dir.join("mcp_config.json");
            fs::write(&outside_config, b"{\"unchanged\":true}").unwrap();
            symlink(outside.path(), home.path().join(".gemini")).unwrap();

            let repository = git_repository();
            let state = tempfile::tempdir().unwrap();
            let store = state.path().join("graph.db");
            let binding = read_binding(repository.path(), &store);
            let (server_name, generated) = host_entry(
                McpHost::Antigravity,
                McpScope::User,
                state.path(),
                repository.path(),
                &store,
            );
            let config_path = home.path().join(".gemini/config/mcp_config.json");

            let read_error =
                read_optional_bounded_config(McpHost::Antigravity, McpScope::User, &config_path)
                    .unwrap_err();
            assert!(read_error.to_string().contains("real directory"));

            let install_error = install_host_configuration(
                McpHost::Antigravity,
                McpScope::User,
                &server_name,
                &binding,
                &config_path,
                &test_roots(state.path()),
                &generated,
            )
            .unwrap_err();
            assert!(install_error.to_string().contains("real directory"));
            assert_eq!(fs::read(&outside_config).unwrap(), b"{\"unchanged\":true}");
        }

        // Case 2: `~/.gemini` is a real directory, and `~/.gemini/config` is a symlink.
        {
            let home = tempfile::tempdir().unwrap();
            let gemini_dir = home.path().join(".gemini");
            fs::create_dir(&gemini_dir).unwrap();
            let outside = tempfile::tempdir().unwrap();
            let outside_config = outside.path().join("mcp_config.json");
            fs::write(&outside_config, b"{\"unchanged\":true}").unwrap();
            symlink(outside.path(), gemini_dir.join("config")).unwrap();

            let repository = git_repository();
            let state = tempfile::tempdir().unwrap();
            let store = state.path().join("graph.db");
            let binding = read_binding(repository.path(), &store);
            let (server_name, generated) = host_entry(
                McpHost::Antigravity,
                McpScope::User,
                state.path(),
                repository.path(),
                &store,
            );
            let config_path = home.path().join(".gemini/config/mcp_config.json");

            let read_error =
                read_optional_bounded_config(McpHost::Antigravity, McpScope::User, &config_path)
                    .unwrap_err();
            assert!(read_error.to_string().contains("real directory"));

            let install_error = install_host_configuration(
                McpHost::Antigravity,
                McpScope::User,
                &server_name,
                &binding,
                &config_path,
                &test_roots(state.path()),
                &generated,
            )
            .unwrap_err();
            assert!(install_error.to_string().contains("real directory"));
            assert_eq!(fs::read(&outside_config).unwrap(), b"{\"unchanged\":true}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unrelated_host_symlink_or_invalid_json_retains_state_without_blocking_codex_uninstall() {
        use std::os::unix::fs::symlink;

        // Case 1: `.agents` in the project is a symlink (e.g. `.agents -> .claude`), and `~/.gemini`
        // in the user home is also a symlink (e.g. dotfiles manager). Uninstalling Codex must still
        // remove the Codex entry and conservatively retain repository state.
        {
            let repository = git_repository();
            let user_home = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            symlink(outside.path(), repository.path().join(".agents")).unwrap();
            symlink(outside.path(), user_home.path().join(".gemini")).unwrap();

            let state = tempfile::tempdir().unwrap();
            let store = state.path().join("graph.db");
            fs::write(&store, b"owned").unwrap();
            let binding = read_binding(repository.path(), &store);

            let codex_dir = repository.path().join(".codex");
            fs::create_dir(&codex_dir).unwrap();
            let codex_config = codex_dir.join("config.toml");
            let installed = codex_entry(state.path(), repository.path(), &store);
            fs::write(&codex_config, &installed).unwrap();

            assert_eq!(
                inspect_other_configurations_in_roots(
                    McpHost::Codex,
                    McpScope::Project,
                    &binding,
                    &test_roots(state.path()),
                    Some(user_home.path()),
                ),
                StateRetention::InspectionFailed
            );
            assert!(
                remove_host_configuration(
                    McpHost::Codex,
                    McpScope::Project,
                    "depgraph",
                    &binding,
                    &codex_config,
                    &test_roots(state.path()),
                )
                .unwrap()
            );
            let remaining =
                parse_toml(&fs::read_to_string(&codex_config).unwrap(), "codex").unwrap();
            assert!(
                checked_server_entry(&remaining, "depgraph")
                    .unwrap()
                    .is_none()
            );
            assert!(store.is_file());
        }

        // Case 2: `.agents/mcp_config.json` contains non-standard JSONC / invalid JSON.
        // Inspecting other hosts must not fail uninstall and must report `InspectionFailed`,
        // unless another valid host genuinely still holds an owned entry (`OtherEntryRemains`).
        {
            let repository = git_repository();
            let user_home = tempfile::tempdir().unwrap();
            let agents_dir = repository.path().join(".agents");
            fs::create_dir(&agents_dir).unwrap();
            fs::write(
                agents_dir.join("mcp_config.json"),
                b"// comment in user-authored file\n{\"mcpServers\":{}}\n",
            )
            .unwrap();

            let state = tempfile::tempdir().unwrap();
            let store = state.path().join("graph.db");
            let binding = read_binding(repository.path(), &store);

            assert_eq!(
                inspect_other_configurations_in_roots(
                    McpHost::Codex,
                    McpScope::Project,
                    &binding,
                    &test_roots(state.path()),
                    Some(user_home.path()),
                ),
                StateRetention::InspectionFailed
            );

            // When Cursor also holds a valid current owned entry, `OtherEntryRemains` wins.
            let (cursor_name, cursor_config) = host_entry(
                McpHost::Cursor,
                McpScope::Project,
                state.path(),
                binding.canonical_root(),
                binding.store_path(),
            );
            let cursor_path = McpHost::Cursor
                .config_path(McpScope::Project, binding.canonical_root())
                .unwrap();
            assert!(
                install_host_configuration(
                    McpHost::Cursor,
                    McpScope::Project,
                    &cursor_name,
                    &binding,
                    &cursor_path,
                    &test_roots(state.path()),
                    &cursor_config,
                )
                .unwrap()
            );
            assert_eq!(
                inspect_other_configurations_in_roots(
                    McpHost::Codex,
                    McpScope::Project,
                    &binding,
                    &test_roots(state.path()),
                    Some(user_home.path()),
                ),
                StateRetention::OtherEntryRemains
            );
        }

        // Case 3: When all other project and user host paths are clean and absent, state is not retained.
        {
            let repository = git_repository();
            let user_home = tempfile::tempdir().unwrap();
            let state = tempfile::tempdir().unwrap();
            let store = state.path().join("graph.db");
            let binding = read_binding(repository.path(), &store);

            assert_eq!(
                inspect_other_configurations_in_roots(
                    McpHost::Codex,
                    McpScope::Project,
                    &binding,
                    &test_roots(state.path()),
                    Some(user_home.path()),
                ),
                StateRetention::NotRetained
            );
        }
    }

    #[test]
    fn empty_or_whitespace_json_config_allows_install_and_does_not_retain_state() {
        let repository = git_repository();
        let user_home = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);

        let agents_dir = binding.canonical_root().join(".agents");
        fs::create_dir(&agents_dir).unwrap();
        let project_config = agents_dir.join("mcp_config.json");
        fs::write(&project_config, b"").unwrap();

        let user_config_dir = user_home.path().join(".gemini/config");
        fs::create_dir_all(&user_config_dir).unwrap();
        fs::write(user_config_dir.join("mcp_config.json"), b"  \n\t\n").unwrap();

        // Empty JSON files in other hosts are treated as `{}` (not `InspectionFailed`).
        assert_eq!(
            inspect_other_configurations_in_roots(
                McpHost::Codex,
                McpScope::Project,
                &binding,
                &test_roots(state.path()),
                Some(user_home.path()),
            ),
            StateRetention::NotRetained
        );

        // `preflight_host_ownership` and `install_host_configuration` succeed on a 0-byte file.
        preflight_host_ownership(
            McpHost::Antigravity,
            McpScope::Project,
            "depgraph",
            &binding,
            &project_config,
            &test_roots(state.path()),
        )
        .unwrap();
        let (server_name, generated) = host_entry(
            McpHost::Antigravity,
            McpScope::Project,
            state.path(),
            binding.canonical_root(),
            binding.store_path(),
        );
        assert!(
            install_host_configuration(
                McpHost::Antigravity,
                McpScope::Project,
                &server_name,
                &binding,
                &project_config,
                &test_roots(state.path()),
                &generated,
            )
            .unwrap()
        );
        verify_host_configuration(
            McpHost::Antigravity,
            McpScope::Project,
            &server_name,
            &project_config,
            &generated,
        )
        .unwrap();
    }

    #[test]
    fn uninstall_workflow_retains_store_on_inspection_failure_and_removes_it_after_repair() {
        let repository = git_repository();
        let user_home = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        fs::write(&store, b"owned").unwrap();

        let roots = ManagedRoots::for_current_host().unwrap();
        let codex_dir = repository.path().join(".codex");
        fs::create_dir(&codex_dir).unwrap();
        let codex_config = codex_dir.join("config.toml");
        let installed = codex_entry(&roots.data, repository.path(), &store);
        fs::write(&codex_config, &installed).unwrap();

        // Seed an invalid `.agents/mcp_config.json` in the project.
        let agents_dir = repository.path().join(".agents");
        fs::create_dir(&agents_dir).unwrap();
        let agents_config = agents_dir.join("mcp_config.json");
        fs::write(&agents_config, b"// invalid jsonc comment\n{").unwrap();

        let request = McpWorkflowRequest {
            host: McpHost::Codex,
            scope: McpScope::Project,
            requested_root: repository.path().to_path_buf(),
            explicit_store: Some(store.clone()),
        };

        // First uninstall removes the Codex entry, reports `InspectionFailed`, and keeps `store`.
        let first = uninstall_resolved(
            &request,
            resolve_binding(&request).unwrap(),
            Some(user_home.path()),
        )
        .unwrap();
        assert!(first.config_changed);
        assert_eq!(first.state_retention, StateRetention::InspectionFailed);
        assert_eq!(first.removed_state_files, 0);
        assert!(store.is_file());
        let remaining = parse_toml(&fs::read_to_string(&codex_config).unwrap(), "codex").unwrap();
        assert!(
            checked_server_entry(&remaining, "depgraph")
                .unwrap()
                .is_none()
        );

        // After fixing `.agents/mcp_config.json` (clearing to 0 bytes), rerunning uninstall removes `store`.
        fs::write(&agents_config, b"").unwrap();
        let second = uninstall_resolved(
            &request,
            resolve_binding(&request).unwrap(),
            Some(user_home.path()),
        )
        .unwrap();
        assert!(!second.config_changed);
        assert_eq!(second.state_retention, StateRetention::NotRetained);
        assert_eq!(second.removed_state_files, 1);
        assert!(!store.exists());
    }

    #[test]
    fn uninstall_removes_only_the_repository_owned_store_family() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        for suffix in ["", "-wal", ".writer-lock", ".operations.sqlite"] {
            fs::write(with_suffix(&store, suffix), b"owned").unwrap();
        }
        let unrelated = state.path().join("keep.txt");
        fs::write(&unrelated, b"keep").unwrap();
        let exclusion = acquire_repository_state_exclusion(&binding).unwrap();
        assert_eq!(remove_repository_state(&binding).unwrap(), 3);
        drop(exclusion);
        assert_eq!(fs::read(unrelated).unwrap(), b"keep");
        assert!(with_suffix(&store, ".writer-lock").is_file());
        assert!(with_suffix(&store, ".operations.sqlite.runner-purge-lock").is_file());
    }

    #[test]
    fn repository_lifecycle_lock_is_shared_across_store_bindings() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let first = read_binding(repository.path(), &state.path().join("first.db"));
        let second = read_binding(repository.path(), &state.path().join("second.db"));

        let setup = acquire_repository_lifecycle_exclusion(&first).unwrap();
        let error = acquire_repository_lifecycle_exclusion(&second).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("setup/update/uninstall is active")
        );
        drop(setup);
        acquire_repository_lifecycle_exclusion(&second).unwrap();
    }

    #[test]
    fn uninstall_fails_before_mutation_while_setup_lifecycle_is_active() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        fs::write(&store, b"owned").unwrap();
        let codex = repository.path().join(".codex");
        fs::create_dir(&codex).unwrap();
        let config_path = codex.join("config.toml");
        let roots = ManagedRoots::for_current_host().unwrap();
        let installed = codex_entry(&roots.data, repository.path(), &store);
        fs::write(&config_path, &installed).unwrap();
        let setup = acquire_repository_lifecycle_exclusion(&binding).unwrap();

        let result = uninstall(&McpWorkflowRequest {
            host: McpHost::Codex,
            scope: McpScope::Project,
            requested_root: repository.path().to_path_buf(),
            explicit_store: Some(store.clone()),
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(config_path).unwrap(), installed);
        assert!(store.is_file());
        drop(setup);
    }

    #[test]
    fn uninstall_fails_before_mutation_while_a_store_writer_is_active() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        fs::write(&store, b"owned").unwrap();
        let codex = repository.path().join(".codex");
        fs::create_dir(&codex).unwrap();
        let config_path = codex.join("config.toml");
        let roots = ManagedRoots::for_current_host().unwrap();
        let installed = codex_entry(&roots.data, repository.path(), &store);
        fs::write(&config_path, &installed).unwrap();
        let writer = acquire_store_writer_lock(&store).unwrap();

        let result = uninstall(&McpWorkflowRequest {
            host: McpHost::Codex,
            scope: McpScope::Project,
            requested_root: repository.path().to_path_buf(),
            explicit_store: Some(store.clone()),
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(config_path).unwrap(), installed);
        assert!(store.is_file());
        drop(writer);
    }

    #[test]
    fn state_cleanup_refuses_an_active_durable_operation_runner() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        fs::write(&store, b"owned").unwrap();
        let journal = operation_journal_path(&binding);
        let runner = try_acquire_operation_runner_exclusion(&journal)
            .unwrap()
            .unwrap();

        assert!(acquire_repository_state_exclusion(&binding).is_err());
        drop(runner);
        assert!(acquire_repository_state_exclusion(&binding).is_ok());
    }

    #[test]
    fn state_cleanup_exclusion_exists_before_repository_state_is_created() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("not-created/graph.db");
        let binding = read_binding(repository.path(), &store);
        assert!(!store.exists());

        let exclusion = acquire_repository_state_exclusion(&binding).unwrap();
        assert!(with_suffix(&store, ".writer-lock").is_file());
        assert!(with_suffix(&store, ".operations.sqlite.runner-purge-lock").is_file());
        assert!(!store.exists());
        drop(exclusion);
    }

    #[test]
    fn uninstall_never_removes_a_custom_store_parent() {
        let repository = git_repository();
        let state = tempfile::tempdir().unwrap();
        let store = state.path().join("graph.db");
        let binding = read_binding(repository.path(), &store);
        fs::write(&store, b"owned").unwrap();
        let exclusion = acquire_repository_state_exclusion(&binding).unwrap();
        assert_eq!(remove_repository_state(&binding).unwrap(), 1);
        drop(exclusion);
        assert!(state.path().is_dir());
    }

    fn describe_failure(status_code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> String {
        describe_safe_scan_failure(
            status_code,
            stdout,
            stderr,
            Path::new("/opt/depgraph/bin/depgraph"),
            Path::new("/state/graph.db"),
            Path::new("/work/repo"),
        )
    }

    fn worker_failure_diagnostic(adapter: &str, kind: &str) -> JsonValue {
        json!({
            "ordinal": 0,
            "id": format!("diagnostic-{adapter}-{kind}"),
            "severity": "error",
            "code": "worker-failure",
            "message": format!("worker-failure:{adapter}:{kind}; failure_phase=launch"),
            "path": null,
            "adapter": adapter,
            "start_line": null,
            "start_column": null,
            "end_line": null,
            "end_column": null,
            "properties": {},
        })
    }

    #[test]
    fn safe_scan_failure_summarizes_json_status_and_diagnostics() {
        let stdout = json!({
            "scan_id": "scan-1",
            "status": "partial",
            "exit_code": 3,
            "error": "web: failed to start node: No such file or directory",
            "diagnostics": [worker_failure_diagnostic("web", "launch")],
        })
        .to_string();

        let message = describe_failure(Some(3), stdout.as_bytes(), b"");

        assert!(message.contains("exit code 3"), "{message}");
        assert!(message.contains("status: partial"), "{message}");
        assert!(
            message.contains("web: failed to start node: No such file or directory"),
            "{message}"
        );
        assert!(
            message.contains("error [worker-failure] worker-failure:web:launch"),
            "{message}"
        );
        assert!(message.contains("adapter: web"), "{message}");
        assert!(!message.contains("stderr:"), "{message}");
    }

    #[test]
    fn safe_scan_failure_lists_only_leading_diagnostics_and_counts_the_rest() {
        let adapters = ["go", "rust", "web", "python", "java", "ruby", "swift"];
        let diagnostics = adapters
            .iter()
            .map(|adapter| worker_failure_diagnostic(adapter, "timeout"))
            .collect::<Vec<_>>();
        let stdout = json!({ "status": "partial", "diagnostics": diagnostics }).to_string();

        let message = describe_failure(Some(3), stdout.as_bytes(), b"");

        for adapter in &adapters[..MAX_SAFE_SCAN_FAILURE_DIAGNOSTICS] {
            assert!(
                message.contains(&format!("worker-failure:{adapter}:timeout")),
                "{message}"
            );
        }
        assert!(
            !message.contains("worker-failure:ruby:timeout"),
            "{message}"
        );
        assert!(
            !message.contains("worker-failure:swift:timeout"),
            "{message}"
        );
        assert!(message.contains("…and 2 more"), "{message}");
    }

    #[test]
    fn safe_scan_failure_without_json_reports_exit_code_and_output_tails() {
        let message = describe_failure(Some(2), b"not json at all", b"error: store is locked\n");

        assert!(message.contains("exit code 2"), "{message}");
        assert!(message.contains("stdout: not json at all"), "{message}");
        assert!(
            message.contains("stderr: error: store is locked"),
            "{message}"
        );
    }

    #[test]
    fn safe_scan_failure_with_only_stderr_reports_it_without_an_empty_stdout() {
        let message = describe_failure(Some(1), b"", b"error: the scan root is unavailable");

        assert!(message.contains("exit code 1"), "{message}");
        assert!(
            message.contains("stderr: error: the scan root is unavailable"),
            "{message}"
        );
        assert!(!message.contains("stdout:"), "{message}");
    }

    #[test]
    fn safe_scan_failure_reports_signal_termination_without_an_exit_code() {
        let message = describe_failure(None, b"", b"");

        assert!(message.contains("terminated by a signal"), "{message}");
    }

    #[test]
    fn safe_scan_failure_bounds_long_output_to_a_utf8_safe_tail() {
        let mut stderr = "あ".repeat(MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES).into_bytes();
        stderr.extend_from_slice(b"final line");
        let stdout = "x".repeat(MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES * 4);

        let message = describe_failure(Some(1), stdout.as_bytes(), &stderr);

        assert!(message.contains("final line"), "{message}");
        assert!(
            message.len() < MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES * 3,
            "message is not bounded: {} bytes",
            message.len()
        );
        assert!(!message.contains('\u{fffd}'), "{message}");
    }

    #[test]
    fn safe_scan_failure_bounds_long_json_messages() {
        let long_error = "e".repeat(MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES * 4);
        let stdout = json!({
            "status": "partial",
            "error": long_error,
            "diagnostics": [{
                "severity": "error",
                "code": "worker-failure",
                "message": long_error,
            }],
        })
        .to_string();

        let message = describe_failure(Some(3), stdout.as_bytes(), b"");

        assert!(
            message.len() < MAX_SAFE_SCAN_OUTPUT_TAIL_BYTES * 3,
            "message is not bounded: {} bytes",
            message.len()
        );
    }

    #[test]
    fn safe_scan_failure_neutralizes_control_characters_from_scan_output() {
        let stdout = json!({
            "status": "partial",
            "error": "web: \u{1b}[31mred\nsecond line",
            "diagnostics": [{
                "severity": "error",
                "code": "worker-failure",
                "message": "bad\rpath\u{1b}]0;title\u{7}",
            }],
        })
        .to_string();

        let message = describe_failure(Some(3), stdout.as_bytes(), b"tail\x1b[2Jcleared\nnext");

        assert!(!message.contains('\u{1b}'), "{message:?}");
        assert!(!message.contains('\r'), "{message:?}");
        assert!(!message.contains('\u{7}'), "{message:?}");
        assert!(
            message.contains("error: web:  [31mred second line"),
            "{message:?}"
        );
        assert!(
            message.contains("stderr: tail [2Jcleared\nnext"),
            "{message:?}"
        );
    }

    #[test]
    fn safe_scan_failure_includes_a_reproduction_command() {
        let message = describe_failure(Some(3), b"", b"");

        assert!(
            message.contains(
                "reproduce with: /opt/depgraph/bin/depgraph --store /state/graph.db scan /work/repo --json"
            ),
            "{message}"
        );
    }

    #[test]
    fn posix_reproduction_command_matches_the_safe_scan_invocation() {
        let command = safe_scan_reproduction_command(
            Path::new("/opt/depgraph/bin/depgraph"),
            Path::new("/state/graph.db"),
            Path::new("/work/repo"),
            ShellQuoting::Posix,
        );

        assert_eq!(
            command,
            "/opt/depgraph/bin/depgraph --store /state/graph.db scan /work/repo --json"
        );
    }

    #[test]
    fn posix_reproduction_command_single_quotes_paths_with_spaces() {
        let command = safe_scan_reproduction_command(
            Path::new("/Users/me/Library/Application Support/depgraph/releases/0.6.4/depgraph"),
            Path::new("/Users/me/Library/Application Support/depgraph/graph.db"),
            Path::new("/work/it's repo"),
            ShellQuoting::Posix,
        );

        assert_eq!(
            command,
            "'/Users/me/Library/Application Support/depgraph/releases/0.6.4/depgraph' --store '/Users/me/Library/Application Support/depgraph/graph.db' scan '/work/it'\\''s repo' --json"
        );
    }

    #[test]
    fn windows_repair_hint_preserves_literal_root_and_store_in_powershell() {
        let request = McpWorkflowRequest {
            host: McpHost::Codex,
            scope: McpScope::User,
            requested_root: PathBuf::from("."),
            explicit_store: Some(PathBuf::from(r"C:\%TEMP%\$env:TEMP\it's a store.db")),
        };
        let root = Path::new(r"C:\work\repo-$HOME\team’s $(1+2)");
        assert_eq!(
            repair_hint_for(&request, root, ShellQuoting::Windows),
            r"`depgraph --store 'C:\%TEMP%\$env:TEMP\it''s a store.db' mcp update --host codex --scope user --root 'C:\work\repo-$HOME\team’’s $(1+2)'` (PowerShell)"
        );
    }

    #[test]
    fn windows_reproduction_command_double_quotes_paths_with_spaces() {
        let command = safe_scan_reproduction_command(
            Path::new(r"C:\Program Files\depgraph\depgraph.exe"),
            Path::new(r"C:\Users\me\AppData\Local\depgraph\graph.db"),
            Path::new(r"C:\work\it's repo"),
            ShellQuoting::Windows,
        );

        assert_eq!(
            command,
            r#""C:\Program Files\depgraph\depgraph.exe" --store C:\Users\me\AppData\Local\depgraph\graph.db scan "C:\work\it's repo" --json"#
        );
    }

    #[test]
    fn windows_quoting_never_uses_single_quotes() {
        assert_eq!(
            quoted_path_for(r"C:\Program Files\depgraph", ShellQuoting::Windows),
            r#""C:\Program Files\depgraph""#
        );
        assert_eq!(quoted_path_for("", ShellQuoting::Windows), r#""""#);
    }

    #[test]
    fn windows_quoting_keeps_trailing_backslashes_from_escaping_the_closing_quote() {
        assert_eq!(
            quoted_path_for(r"C:\my dir\", ShellQuoting::Windows),
            r#""C:\my dir\\""#
        );
    }

    #[test]
    fn windows_quoting_escapes_embedded_double_quotes() {
        assert_eq!(
            quoted_path_for(r#"C:\a"b"#, ShellQuoting::Windows),
            r#""C:\a\"b""#
        );
        assert_eq!(
            quoted_path_for(r#"C:\a\"b"#, ShellQuoting::Windows),
            r#""C:\a\\\"b""#
        );
    }

    #[test]
    fn posix_quoting_leaves_plain_paths_unquoted() {
        assert_eq!(
            quoted_path_for("/work/repo", ShellQuoting::Posix),
            "/work/repo"
        );
        assert_eq!(quoted_path_for("", ShellQuoting::Posix), "''");
    }

    #[test]
    fn download_progress_uses_a_progress_bar_only_on_a_terminal() {
        assert_eq!(download_progress_arguments(true), ["--progress-bar"]);
        assert_eq!(download_progress_arguments(false), ["--silent"]);
    }

    #[test]
    fn github_api_token_selection_prefers_gh_token_and_validates_syntax() {
        assert_eq!(
            select_github_api_token(
                Some(OsStr::new("ghs_primary_123")),
                Some(OsStr::new("ghp_fallback"))
            ),
            Some("ghs_primary_123".to_owned())
        );
        assert_eq!(
            select_github_api_token(
                Some(OsStr::new("   ")),
                Some(OsStr::new("github_pat_abc-123.XYZ"))
            ),
            Some("github_pat_abc-123.XYZ".to_owned())
        );
        assert_eq!(
            select_github_api_token(None, Some(OsStr::new("ghp_fallback"))),
            Some("ghp_fallback".to_owned())
        );
        assert_eq!(select_github_api_token(None, None), None);
        assert_eq!(
            select_github_api_token(
                Some(OsStr::new("bad\"quote")),
                Some(OsStr::new("ghp_fallback"))
            ),
            None
        );
        assert_eq!(
            select_github_api_token(Some(OsStr::new("bad\nurl = https://evil.test")), None),
            None
        );
        assert_eq!(
            select_github_api_token(Some(OsStr::new("token with space")), None),
            None
        );
        let oversized = "a".repeat(MAX_GITHUB_API_TOKEN_BYTES + 1);
        assert_eq!(
            select_github_api_token(Some(OsStr::new(&oversized)), None),
            None
        );
        let exact_limit = "a".repeat(MAX_GITHUB_API_TOKEN_BYTES);
        assert_eq!(
            select_github_api_token(Some(OsStr::new(&exact_limit)), None),
            Some(exact_limit)
        );
    }

    #[test]
    fn official_github_release_api_url_guard_accepts_only_canonical_tag_urls() {
        assert!(is_official_github_release_api_url(
            "https://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/v0.7.7"
        ));
        for rejected in [
            "https://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/",
            "https://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/..",
            "https://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/v0.7.7/extra",
            "https://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/v0.7.7?foo=1",
            "https://api.github.com/repos/other/repo/releases/tags/v0.7.7",
            "https://github.com/TamaT-LLC/depgraph-cli/releases/download/v0.7.7/asset.tar.gz",
            "http://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/v0.7.7",
        ] {
            assert!(
                !is_official_github_release_api_url(rejected),
                "unexpectedly accepted {rejected}"
            );
        }
    }

    #[test]
    fn github_auth_curl_config_formats_bearer_header_and_rejects_injection() {
        assert_eq!(
            github_auth_curl_config("ghs_exampleToken_123").unwrap(),
            "header = \"Authorization: Bearer ghs_exampleToken_123\"\n"
        );
        assert!(github_auth_curl_config("bad\"token").is_err());
        assert!(github_auth_curl_config("bad\ntoken").is_err());
        assert_eq!(
            redacted_bounded_stderr(
                b"failed with ghs_secret123 in stderr",
                Some("ghs_secret123")
            ),
            "failed with [REDACTED] in stderr"
        );
        assert!(should_retry_unauthenticated(
            "official GitHub release API request failed: curl: (56) The requested URL returned error: 401"
        ));
        assert!(should_retry_unauthenticated(
            "official GitHub release API request failed: curl: (22) The requested URL returned error: 403"
        ));
        assert!(!should_retry_unauthenticated(
            "official GitHub release API request failed: curl: (22) The requested URL returned error: 404"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn curl_get_bytes_passes_github_token_only_via_stdin_config_and_falls_back_on_auth_error() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        let argv_log = temp.path().join("argv.log");
        let stdin_log = temp.path().join("stdin.log");
        let count_file = temp.path().join("count.txt");
        let fake_curl = temp.path().join("fake-curl");

        let script = format!(
            "#!/bin/sh\n\
             count=0\n\
             if [ -f '{count}' ]; then count=$(cat '{count}'); fi\n\
             count=$((count + 1))\n\
             printf '%s' \"$count\" > '{count}'\n\
             printf 'CALL %s:%s\\n' \"$count\" \"$*\" >> '{argv}'\n\
             stdin_data=$(cat)\n\
             printf 'CALL %s:%s\\n' \"$count\" \"$stdin_data\" >> '{stdin}'\n\
             if [ \"$count\" -eq 1 ]; then\n\
               printf '{{\"tag_name\":\"v0.7.7\"}}'\n\
               exit 0\n\
             elif [ \"$count\" -eq 2 ]; then\n\
               printf 'curl: (56) The requested URL returned error: 401\\n' >&2\n\
               exit 56\n\
             elif [ \"$count\" -eq 3 ]; then\n\
               printf '{{\"tag_name\":\"v0.7.7\",\"fallback\":true}}'\n\
               exit 0\n\
             elif [ \"$count\" -eq 4 ]; then\n\
               printf '{{\"other_host\":true}}'\n\
               exit 0\n\
             else\n\
               printf 'curl: (22) The requested URL returned error: 500 ghs_super_secret_token\\n' >&2\n\
               exit 22\n\
             fi\n",
            count = count_file.display(),
            argv = argv_log.display(),
            stdin = stdin_log.display(),
        );
        fs::write(&fake_curl, script).unwrap();
        fs::set_permissions(&fake_curl, fs::Permissions::from_mode(0o755)).unwrap();

        let client = CurlClient {
            executable: fake_curl,
            search_path: OsString::from("/usr/bin:/bin"),
            windows_system_root: None,
            windows_directory: None,
            github_token: Some("ghs_super_secret_token".to_owned()),
        };

        let official_url =
            "https://api.github.com/repos/TamaT-LLC/depgraph-cli/releases/tags/v0.7.7";

        // Call 1: authenticated success on official API URL.
        let body = client.get_bytes(official_url, 1024).unwrap();
        assert_eq!(body, br#"{"tag_name":"v0.7.7"}"#);

        // Call 2 -> 401 -> automatic unauthenticated fallback (Call 3).
        let fallback_body = client.get_bytes(official_url, 1024).unwrap();
        assert_eq!(fallback_body, br#"{"tag_name":"v0.7.7","fallback":true}"#);

        // Call 4: non-official URL must never receive the GitHub token.
        let non_official_body = client
            .get_bytes(
                "https://api.github.com/repos/other/repo/releases/tags/v0.7.7",
                1024,
            )
            .unwrap();
        assert_eq!(non_official_body, br#"{"other_host":true}"#);

        // Call 5: non-auth error (500) does not retry and redacts the token from stderr.
        let error = client.get_bytes(official_url, 1024).unwrap_err();
        let error_text = error.to_string();
        assert!(
            error_text.contains("returned error: 500 [REDACTED]"),
            "unexpected error text: {error_text}"
        );
        assert!(
            !error_text.contains("ghs_super_secret_token"),
            "token leaked in error text: {error_text}"
        );

        let recorded_argv = fs::read_to_string(&argv_log).unwrap();
        assert!(
            !recorded_argv.contains("ghs_super_secret_token"),
            "token must never appear in curl argv: {recorded_argv}"
        );
        let argv_lines: Vec<&str> = recorded_argv.lines().collect();
        assert_eq!(argv_lines.len(), 5, "expected 5 curl calls: {argv_lines:?}");
        assert!(argv_lines[0].contains("--config -"));
        assert!(argv_lines[1].contains("--config -"));
        assert!(!argv_lines[2].contains("--config -"));
        assert!(!argv_lines[3].contains("--config -"));
        assert!(argv_lines[4].contains("--config -"));

        let recorded_stdin = fs::read_to_string(&stdin_log).unwrap();
        let stdin_lines: Vec<&str> = recorded_stdin.lines().collect();
        assert_eq!(
            stdin_lines.len(),
            5,
            "expected 5 stdin records: {stdin_lines:?}"
        );
        assert_eq!(
            stdin_lines[0],
            "CALL 1:header = \"Authorization: Bearer ghs_super_secret_token\""
        );
        assert_eq!(
            stdin_lines[1],
            "CALL 2:header = \"Authorization: Bearer ghs_super_secret_token\""
        );
        assert_eq!(stdin_lines[2], "CALL 3:");
        assert_eq!(stdin_lines[3], "CALL 4:");
        assert_eq!(
            stdin_lines[4],
            "CALL 5:header = \"Authorization: Bearer ghs_super_secret_token\""
        );
    }
}
