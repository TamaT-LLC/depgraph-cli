use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use depgraph_protocol::MAX_EVENT_LINE_BYTES;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::policy::PolicyConfig;

pub const CONFIG_FILE: &str = ".depgraph.toml";
pub const STORE_DIR_ENV: &str = "DEPGRAPH_STORE_DIR";
pub const DEFAULT_RETAIN_ANONYMOUS_SNAPSHOTS: usize = 5;
pub const DEFAULT_AUTO_VACUUM_FREELIST_PERCENT: u8 = 20;

/// パターンや名前に含まれる文言でセキュリティ違反と誤判定しないための入力エラー。
#[derive(Debug, thiserror::Error)]
pub enum ScanInputError {
    #[error("scan.exclude requires a repository-relative glob: {0:?}")]
    InvalidPath(String),
    #[error("invalid scan.exclude glob: {0}")]
    InvalidGlob(#[from] ignore::Error),
    #[error("unknown scan --profile selector {0:?}")]
    UnknownProfile(String),
    #[error("scan --profile selector {0:?} has no matching inputs")]
    MissingProfile(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub scan: ScanConfig,
    pub daemon: DaemonConfig,
    pub build: BuildConfig,
    pub store: StoreConfig,
    pub strict: StrictConfig,
    pub profiles: ProfileConfig,
    /// この実行で選択した言語。空なら検出した全言語を使う。
    #[serde(skip)]
    pub selected_languages: BTreeSet<String>,
    pub policy: PolicyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreConfig {
    pub auto_prune_on_scan: bool,
    pub retain_anonymous_snapshots: usize,
    pub auto_vacuum_freelist_percent: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    pub worker_timeout_seconds: u64,
    /// Resident memory budget for each isolated worker process tree.
    pub max_worker_memory_bytes: u64,
    pub max_concurrent_units: usize,
    pub max_unit_source_files: usize,
    /// Owned source bytes one execution unit may emit before the pre-split
    /// planner partitions it, where the adapter boundary permits a split.
    pub max_unit_source_bytes: u64,
    /// Source bytes one loader context may hold before the planner reports the
    /// execution unit as over budget or stages its bodies.
    pub max_context_source_bytes: u64,
    /// An explicit caller budget; progressing scans have no aggregate deadline by default.
    pub total_budget_seconds: Option<u64>,
    pub max_protocol_line_bytes: usize,
    pub max_protocol_bytes: usize,
    pub max_stderr_bytes: usize,
    pub follow_symlinks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub debounce_milliseconds: u64,
    pub ignored_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BuildConfig {
    pub ignored_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StrictConfig {
    pub max_unresolved: u64,
    pub max_skipped: u64,
    pub max_unsupported_syntax: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileConfig {
    pub rust_features: Vec<String>,
    pub rust_targets: Vec<String>,
    pub rust_mode: String,
    pub go_tags: Vec<String>,
    pub go_call_graph: String,
    pub web_environments: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            scan: ScanConfig::default(),
            daemon: DaemonConfig::default(),
            build: BuildConfig::default(),
            store: StoreConfig::default(),
            strict: StrictConfig::default(),
            profiles: ProfileConfig::default(),
            selected_languages: BTreeSet::new(),
            policy: PolicyConfig::default(),
        }
    }
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            auto_prune_on_scan: true,
            retain_anonymous_snapshots: DEFAULT_RETAIN_ANONYMOUS_SNAPSHOTS,
            auto_vacuum_freelist_percent: DEFAULT_AUTO_VACUUM_FREELIST_PERCENT,
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            debounce_milliseconds: 200,
            ignored_paths: Vec::new(),
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            worker_timeout_seconds: 300,
            // A kill threshold, not a reservation. depgraph-cli's own Rust HIR
            // scan peaks at 3.2–3.5 GiB with the attested sysroot (#598).
            max_worker_memory_bytes: 6 * 1024 * 1024 * 1024,
            max_concurrent_units: 2,
            // Loading a compiler context dominates tiny source batches. Start
            // with enough files to amortize it; worker memory/output limits
            // and resumable re-splitting still bound expensive batches.
            max_unit_source_files: 2048,
            max_unit_source_bytes: 8 * 1024 * 1024,
            max_context_source_bytes: 64 * 1024 * 1024,
            total_budget_seconds: None,
            max_protocol_line_bytes: 1024 * 1024,
            // depgraph-cli's own Rust HIR stream is 650–700 MiB (#598).
            max_protocol_bytes: 1024 * 1024 * 1024,
            max_stderr_bytes: 10 * 1024 * 1024,
            follow_symlinks: false,
        }
    }
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            rust_features: Vec::new(),
            rust_targets: Vec::new(),
            rust_mode: "check".to_owned(),
            go_tags: Vec::new(),
            go_call_graph: "rta-cha".to_owned(),
            web_environments: vec!["server".to_owned(), "browser".to_owned()],
        }
    }
}

impl Config {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let config: Self = toml::from_str(raw).context("failed to parse repository config")?;
        if config.schema_version != 1 {
            bail!(
                "unsupported config schema_version {}; expected 1",
                config.schema_version
            );
        }
        config.validate()?;
        Ok(config)
    }

    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(CONFIG_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
            }
        }
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let canonical_path = path
            .canonicalize()
            .with_context(|| format!("failed to resolve {}", path.display()))?;
        if !canonical_path.starts_with(&canonical_root) {
            bail!(
                "security policy violation: config path {} escapes scan root {}",
                path.display(),
                canonical_root.display()
            );
        }
        let raw = std::fs::read_to_string(&canonical_path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("invalid {}", path.display()))
    }

    fn validate(&self) -> Result<()> {
        crate::repository_inventory::compile_excludes(&self.scan.exclude)?;
        if self.scan.worker_timeout_seconds == 0 {
            bail!("scan.worker_timeout_seconds must be at least 1");
        }
        if self.scan.max_worker_memory_bytes == 0 {
            bail!("scan.max_worker_memory_bytes must be at least 1");
        }
        if !(1..=64).contains(&self.scan.max_concurrent_units) {
            bail!("scan.max_concurrent_units must be between 1 and 64");
        }
        if !(1..=4096).contains(&self.scan.max_unit_source_files) {
            bail!("scan.max_unit_source_files must be between 1 and 4096");
        }
        if self.scan.max_unit_source_bytes == 0 {
            bail!("scan.max_unit_source_bytes must be at least 1");
        }
        if self.scan.max_context_source_bytes < self.scan.max_unit_source_bytes {
            bail!("scan.max_context_source_bytes must be at least scan.max_unit_source_bytes");
        }
        if self
            .scan
            .total_budget_seconds
            .is_some_and(|seconds| !(1..=30_931_200).contains(&seconds))
        {
            bail!("scan.total_budget_seconds must be between 1 and 30931200 when specified");
        }
        if self.scan.max_protocol_line_bytes == 0 {
            bail!("scan.max_protocol_line_bytes must be at least 1");
        }
        if self.scan.max_protocol_line_bytes > MAX_EVENT_LINE_BYTES {
            bail!(
                "scan.max_protocol_line_bytes must not exceed the protocol limit of {MAX_EVENT_LINE_BYTES}"
            );
        }
        if self.scan.max_protocol_bytes == 0 {
            bail!("scan.max_protocol_bytes must be at least 1");
        }
        if self.scan.max_protocol_bytes < self.scan.max_protocol_line_bytes {
            bail!("scan.max_protocol_bytes must be at least scan.max_protocol_line_bytes");
        }
        if self.scan.max_stderr_bytes == 0 {
            bail!("scan.max_stderr_bytes must be at least 1");
        }
        if self.scan.follow_symlinks {
            bail!("scan.follow_symlinks=true is not permitted by the safe-scan policy");
        }
        if !(10..=60_000).contains(&self.daemon.debounce_milliseconds) {
            bail!("daemon.debounce_milliseconds must be between 10 and 60000");
        }
        let mut ignored_paths = self.daemon.ignored_paths.clone();
        ignored_paths.sort();
        ignored_paths.dedup();
        if ignored_paths.len() != self.daemon.ignored_paths.len() {
            bail!("daemon.ignored_paths must not contain duplicates");
        }
        for path in &ignored_paths {
            validate_ignored_path("daemon", path)?;
        }
        let mut build_ignored_paths = self.build.ignored_paths.clone();
        build_ignored_paths.sort();
        build_ignored_paths.dedup();
        if build_ignored_paths.len() != self.build.ignored_paths.len() {
            bail!("build.ignored_paths must not contain duplicates");
        }
        for path in &build_ignored_paths {
            validate_ignored_path("build", path)?;
        }
        if !matches!(self.profiles.rust_mode.as_str(), "check" | "build" | "test") {
            bail!("profiles.rust_mode must be check, build, or test");
        }
        if !matches!(self.profiles.go_call_graph.as_str(), "rta-cha" | "vta") {
            bail!("profiles.go_call_graph must be rta-cha or vta");
        }
        if self.store.retain_anonymous_snapshots > 10_000 {
            bail!("store.retain_anonymous_snapshots must be at most 10000");
        }
        if self.store.auto_vacuum_freelist_percent > 100 {
            bail!("store.auto_vacuum_freelist_percent must be between 0 and 100");
        }
        self.policy.validate()?;
        Ok(())
    }

    pub fn render_default() -> Result<String> {
        toml::to_string_pretty(&Self::default()).context("failed to serialize default config")
    }
}

fn validate_ignored_path(section: &str, path: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        bail!("{section} ignored path {path:?} must be a normalized repository-relative path");
    }
    Ok(())
}

pub fn init_config(root: &Path, force: bool) -> Result<PathBuf> {
    let path = root.join(CONFIG_FILE);
    let existing = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    if existing.is_some() && !force {
        bail!(
            "{} already exists; use --force to replace it",
            path.display()
        );
    }
    if force && let Some(metadata) = existing {
        if metadata.is_dir() {
            bail!("{} is a directory and cannot be replaced", path.display());
        }
        // Unlink first so --force cannot follow a symbolic or hard link and
        // overwrite content outside the repository.
        std::fs::remove_file(&path)
            .with_context(|| format!("failed to replace {}", path.display()))?;
    }
    std::fs::write(&path, Config::render_default()?)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(path)
}

pub fn default_store_base_dir() -> Result<PathBuf> {
    if let Some(override_dir) = std::env::var_os(STORE_DIR_ENV)
        && !override_dir.is_empty()
    {
        return resolve_store_base_dir_override(Path::new(&override_dir));
    }
    let project_dirs = ProjectDirs::from("com", "TamaT", "depgraph")
        .context("could not determine the operating system cache directory")?;
    Ok(project_dirs.cache_dir().to_path_buf())
}

fn resolve_store_base_dir_override(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("{STORE_DIR_ENV} must not be empty");
    }
    std::path::absolute(path)
        .with_context(|| format!("failed to resolve {STORE_DIR_ENV} path {}", path.display()))
}

pub fn default_repositories_store_dir() -> Result<PathBuf> {
    Ok(default_store_base_dir()?.join("repositories"))
}

pub fn default_store_path(root: &Path) -> Result<PathBuf> {
    default_store_path_in_repositories_dir(&default_repositories_store_dir()?, root)
}

fn default_store_path_in_repositories_dir(repositories_dir: &Path, root: &Path) -> Result<PathBuf> {
    let identity = repository_identity(root);
    Ok(repositories_dir.join(identity).join("graph.db"))
}

pub fn repository_identity(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trips() -> Result<()> {
        let rendered = Config::render_default()?;
        let parsed: Config = toml::from_str(&rendered)?;
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.scan.worker_timeout_seconds, 300);
        assert_eq!(parsed.scan.max_worker_memory_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(parsed.scan.max_protocol_bytes, 1024 * 1024 * 1024);
        assert_eq!(parsed.scan.max_unit_source_bytes, 8 * 1024 * 1024);
        assert_eq!(parsed.scan.max_context_source_bytes, 64 * 1024 * 1024);
        assert_eq!(parsed.daemon.debounce_milliseconds, 200);
        assert!(parsed.build.ignored_paths.is_empty());
        assert!(parsed.store.auto_prune_on_scan);
        assert_eq!(
            parsed.store.retain_anonymous_snapshots,
            DEFAULT_RETAIN_ANONYMOUS_SNAPSHOTS
        );
        assert_eq!(
            parsed.store.auto_vacuum_freelist_percent,
            DEFAULT_AUTO_VACUUM_FREELIST_PERCENT
        );
        assert_eq!(parsed.strict.max_unresolved, 0);
        assert_eq!(parsed.profiles.rust_mode, "check");
        assert_eq!(parsed.profiles.go_call_graph, "rta-cha");
        assert_eq!(parsed.policy.schema_version, "1.0");
        Ok(())
    }

    #[test]
    fn versioned_policy_round_trips_through_toml_and_loads() -> Result<()> {
        let policy: PolicyConfig =
            serde_json::from_str(include_str!("../tests/fixtures/policy-v1.golden.json"))?;
        let config = Config {
            policy,
            ..Config::default()
        };
        let root = tempfile::tempdir()?;
        std::fs::write(
            root.path().join(CONFIG_FILE),
            toml::to_string_pretty(&config)?,
        )?;

        let loaded = Config::load(root.path())?;
        assert_eq!(loaded.policy.rules.len(), 2);
        assert_eq!(loaded.policy.suppressions.len(), 1);
        Ok(())
    }

    #[test]
    fn build_ignored_paths_load_and_reject_unknown_keys() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(
            root.path().join(CONFIG_FILE),
            "schema_version = 1\n[build]\nignored_paths = ['.claude', '.next/cache']\n",
        )?;
        let loaded = Config::load(root.path())?;
        assert_eq!(
            loaded.build.ignored_paths,
            vec![".claude".to_owned(), ".next/cache".to_owned()]
        );
        std::fs::write(
            root.path().join(CONFIG_FILE),
            "schema_version = 1\n[build]\nexcluded_paths = ['.claude']\n",
        )?;
        let error = format!("{:#}", Config::load(root.path()).unwrap_err());
        assert!(
            error.contains("unknown") || error.contains("excluded_paths"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn config_rejects_unknown_fields_and_invalid_worker_limits() -> Result<()> {
        let root = tempfile::tempdir()?;
        for raw in [
            "schema_version = 1\nunknown_option = true\n",
            "schema_version = 1\n[scan]\nworker_timout_seconds = 5\n",
            "schema_version = 1\n[scan]\nworker_timeout_seconds = 0\n",
            "schema_version = 1\n[scan]\nmax_worker_memory_bytes = 0\n",
            "schema_version = 1\n[scan]\nmax_concurrent_units = 0\n",
            "schema_version = 1\n[scan]\nmax_concurrent_units = 65\n",
            "schema_version = 1\n[scan]\nmax_unit_source_files = 0\n",
            "schema_version = 1\n[scan]\nmax_unit_source_files = 4097\n",
            "schema_version = 1\n[scan]\nmax_unit_source_bytes = 0\n",
            "schema_version = 1\n[scan]\nmax_unit_source_bytes = 2\nmax_context_source_bytes = 1\n",
            "schema_version = 1\n[scan]\ntotal_budget_seconds = 0\n",
            "schema_version = 1\n[scan]\ntotal_budget_seconds = 30931201\n",
            "schema_version = 1\n[scan]\nmax_protocol_line_bytes = 0\n",
            "schema_version = 1\n[scan]\nmax_protocol_bytes = 0\n",
            "schema_version = 1\n[scan]\nmax_stderr_bytes = 0\n",
            "schema_version = 1\n[scan]\nfollow_symlinks = true\n",
            "schema_version = 1\n[daemon]\ndebounce_milliseconds = 0\n",
            "schema_version = 1\n[daemon]\nignored_paths = ['../outside']\n",
            "schema_version = 1\n[daemon]\nignored_paths = ['vendor', 'vendor']\n",
            "schema_version = 1\n[build]\nunknown = true\n",
            "schema_version = 1\n[build]\nignored_paths = ['../outside']\n",
            "schema_version = 1\n[build]\nignored_paths = ['vendor', 'vendor']\n",
            "schema_version = 1\n[store]\nunknown = true\n",
            "schema_version = 1\n[store]\nretain_anonymous_snapshots = 10001\n",
            "schema_version = 1\n[store]\nauto_vacuum_freelist_percent = 101\n",
            "schema_version = 1\n[profiles]\nrust_mode = 'release'\n",
            "schema_version = 1\n[profiles]\ngo_call_graph = 'pta'\n",
            "schema_version = 1\n[policy]\nschema_version = '2.0'\n",
            "schema_version = 1\n[policy]\nschema_version = '1.0'\nunknown = true\n",
        ] {
            std::fs::write(root.path().join(CONFIG_FILE), raw)?;
            assert!(Config::load(root.path()).is_err(), "accepted {raw:?}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn config_symlink_must_not_escape_the_scan_root() -> Result<()> {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir()?;
        let outside = tempfile::NamedTempFile::new()?;
        std::fs::write(outside.path(), "schema_version = 1\n")?;
        symlink(outside.path(), root.path().join(CONFIG_FILE))?;

        let error = Config::load(root.path()).unwrap_err().to_string();
        assert!(error.contains("security policy"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn forced_init_replaces_a_symlink_without_overwriting_its_target() -> Result<()> {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir()?;
        let outside = tempfile::NamedTempFile::new()?;
        std::fs::write(outside.path(), "outside must remain unchanged\n")?;
        symlink(outside.path(), root.path().join(CONFIG_FILE))?;

        init_config(root.path(), true)?;
        assert_eq!(
            std::fs::read_to_string(outside.path())?,
            "outside must remain unchanged\n"
        );
        assert!(
            !std::fs::symlink_metadata(root.path().join(CONFIG_FILE))?
                .file_type()
                .is_symlink()
        );
        Ok(())
    }

    #[test]
    fn store_base_dir_override_resolves_repositories_graph_db_path() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = resolve_store_base_dir_override(temp.path())?;
        let repo = temp.path().join("repo");
        std::fs::create_dir(&repo)?;
        let store_path = default_store_path_in_repositories_dir(&base.join("repositories"), &repo)?;
        let expected_identity = repository_identity(&repo);
        assert_eq!(
            store_path,
            base.join("repositories")
                .join(expected_identity)
                .join("graph.db")
        );
        Ok(())
    }
}
