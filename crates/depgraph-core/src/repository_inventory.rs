use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

use anyhow::{Context, Result, bail};
use ignore::{
    DirEntry, WalkBuilder,
    gitignore::{Gitignore, GitignoreBuilder},
};
use serde::{Deserialize, Serialize};

use crate::{config::ScanInputError, worker::resolve_safe_executable};

pub(crate) mod go_embed;

pub(crate) const REPOSITORY_INVENTORY_CONTRACT_VERSION: &str =
    "depgraph-repository-file-inventory-v1";
const MAX_REPOSITORY_INVENTORY_BYTES: usize = 64 * 1024 * 1024;
const MAX_REPOSITORY_INVENTORY_FILES: usize = 1_000_000;

const GENERATED_DIRECTORIES: &[&str] = &[
    ".cache",
    ".depgraph",
    ".git",
    ".hg",
    ".next",
    ".output",
    ".svn",
    ".turbo",
    ".astro",
    ".yarn",
    "node_modules",
    "target",
];

/// Yarn writes this loader beside `.pnp.cjs`, which is only read as configuration.
const GENERATED_FILES: &[&str] = &[".pnp.loader.mjs"];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepositoryFileInventory {
    pub contract_version: String,
    pub paths: Vec<String>,
}

pub(crate) fn compile_excludes(patterns: &[String]) -> Result<Gitignore, ScanInputError> {
    let mut builder = GitignoreBuilder::new("");
    builder.allow_unclosed_class(false);
    for pattern in patterns {
        if pattern.trim() != pattern
            || pattern.contains(['\\', ':'])
            || pattern.contains("..")
            || pattern.chars().any(char::is_control)
            || pattern
                .split('/')
                .any(|part| part.is_empty() || part == ".")
        {
            return Err(ScanInputError::InvalidPath(pattern.clone()));
        }
        // 先頭の / でルートに固定し、! や # を否定・コメントとして解釈させない。
        builder.add_line(None, &format!("/{pattern}"))?;
        // 一覧にはディレクトリ自体がない。リテラルの指定だけ配下にも広げ、
        // fixtures/* のような glob の深さは変えない。
        if !pattern.contains(['*', '?', '[', '{']) {
            builder.add_line(None, &format!("/{pattern}/**"))?;
        }
    }
    Ok(builder.build()?)
}

// 計画、ワーカー入力の直列化、キャッシュ検証は同じタスクで一覧を再取得する。
// 並行する別のスキャンに条件を持ち越さない。
tokio::task_local! {
    pub(crate) static SCAN_FILTER: InventoryFilter;
}

pub(crate) struct InventoryFilter {
    exclude: Gitignore,
    languages: BTreeSet<String>,
    pub(crate) go_source_digest: OnceLock<Result<String, ()>>,
    go_embeds: go_embed::GoEmbedMemo,
    // スキャン中に書き換わる Store を埋め込んでいるときは、Go のキャッシュを使わない。
    pub(crate) store_path: Option<PathBuf>,
}

/// スキャンの外で行う計画や事前確認にも、その処理の実効設定を適用する。
pub(crate) fn with_inventory_filter<T>(
    config: &crate::Config,
    run: impl FnOnce() -> Result<T>,
) -> Result<T> {
    SCAN_FILTER.sync_scope(InventoryFilter::new(config)?, run)
}

impl InventoryFilter {
    pub(crate) fn new(config: &crate::Config) -> Result<Self> {
        Ok(Self {
            exclude: compile_excludes(&config.scan.exclude)?,
            languages: config.selected_languages.clone(),
            go_source_digest: OnceLock::new(),
            go_embeds: go_embed::GoEmbedMemo::default(),
            store_path: None,
        })
    }

    fn filter(&self, paths: &mut Vec<String>) -> Result<()> {
        if !self.exclude.is_empty() || !self.languages.is_empty() {
            paths.retain(|path| self.includes(path));
        }
        if !self.languages.is_empty() {
            let detected = crate::worker::detect_adapters_from_paths(paths);
            for name in &self.languages {
                if !detected.iter().any(|adapter| adapter.name() == name) {
                    return Err(ScanInputError::MissingProfile(name.clone()).into());
                }
            }
        }
        Ok(())
    }

    fn includes(&self, path: &str) -> bool {
        use crate::analysis_plan::{AnalysisAdapter, path_belongs_to_adapter};
        if self.exclude.matched(path, false).is_ignore() {
            return false;
        }
        if self.languages.is_empty() {
            return true;
        }
        // 共通設定は残し、選択していない言語のソースとマニフェストを計画から外す。
        let adapters = [
            AnalysisAdapter::Rust,
            AnalysisAdapter::Go,
            AnalysisAdapter::Web,
        ];
        adapters
            .iter()
            .all(|&adapter| path_belongs_to_adapter(path, adapter))
            || adapters.iter().any(|&adapter| {
                self.languages.contains(adapter.as_str()) && path_belongs_to_adapter(path, adapter)
            })
    }
}

pub(crate) fn build_repository_file_inventory(root: &Path) -> Result<RepositoryFileInventory> {
    let root = root
        .canonicalize()
        .context("repository inventory root is unavailable")?;
    if !root.is_dir() {
        bail!("repository inventory root must be a directory");
    }
    let mut paths =
        select_repository_inventory(git_inventory(&root)?, || fallback_inventory(&root))?;
    SCAN_FILTER
        .try_with(|filter| filter.filter(&mut paths))
        .unwrap_or(Ok(()))?;
    Ok(RepositoryFileInventory {
        contract_version: REPOSITORY_INVENTORY_CONTRACT_VERSION.to_owned(),
        paths,
    })
}

fn select_repository_inventory(
    git: Option<Vec<String>>,
    fallback: impl FnOnce() -> Result<Vec<String>>,
) -> Result<Vec<String>> {
    match git {
        Some(paths) => Ok(paths),
        None => fallback(),
    }
}

fn git_inventory(root: &Path) -> Result<Option<Vec<String>>> {
    let Ok(git) = resolve_safe_executable("git", root) else {
        return Ok(None);
    };
    let top_level = Command::new(&git)
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-toplevel"])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .context("failed to identify repository inventory Git root")?;
    if !top_level.status.success() {
        return Ok(None);
    }
    let top_level = std::str::from_utf8(&top_level.stdout)
        .context("repository inventory Git root is not UTF-8")?
        .trim();
    let top_level = Path::new(top_level)
        .canonicalize()
        .context("failed to canonicalize repository inventory Git root")?;
    if top_level != root {
        return Ok(None);
    }

    let output = Command::new(git)
        .arg("-C")
        .arg(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .context("failed to enumerate repository files with Git")?;
    if !output.status.success() {
        return Ok(None);
    }
    if output.stdout.len() > MAX_REPOSITORY_INVENTORY_BYTES {
        bail!("repository inventory exceeds its closed byte limit");
    }
    let mut paths = BTreeSet::new();
    for raw in output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|raw| !raw.is_empty())
    {
        let relative =
            std::str::from_utf8(raw).context("repository inventory path is not UTF-8")?;
        if excluded_relative_path(relative)? {
            continue;
        }
        let absolute = root.join(relative);
        match fs::symlink_metadata(&absolute) {
            Ok(metadata) if metadata.is_file() || metadata.file_type().is_symlink() => {
                paths.insert(relative.to_owned());
            }
            Ok(_) => {
                // A nested repository or worktree is represented by its
                // directory entry. Never cross that repository boundary.
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // The index may retain a deleted tracked path.
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect repository file {relative}"));
            }
        }
        if paths.len() > MAX_REPOSITORY_INVENTORY_FILES {
            bail!("repository inventory exceeds its closed file-count limit");
        }
    }
    Ok(Some(paths.into_iter().collect()))
}

fn fallback_inventory(root: &Path) -> Result<Vec<String>> {
    walk_inventory(root, None)
}

fn is_go_source(path: &str) -> bool {
    path.ends_with(".go") || path.ends_with(".s") || path.ends_with(".S")
}

/// 現在のスキャンの明示除外に一致するかどうか。
pub(crate) fn is_explicitly_excluded(path: &str) -> bool {
    SCAN_FILTER
        .try_with(|filter| filter.exclude.matched(path, false).is_ignore())
        .unwrap_or(false)
}

#[cfg(test)]
pub(crate) fn go_supplemental_sources(root: &Path) -> Result<Vec<String>> {
    let inventory = build_repository_file_inventory(root)?;
    supplemental_go_sources(root, &inventory.paths, &is_explicitly_excluded)
}

// ワーカーの解析対象には追加せず、Go コンパイラが読む一覧外の生成コードだけを
// キャッシュの追加入力にする。明示除外は overlay で消えるため対象にしない。
pub(crate) fn supplemental_go_sources(
    root: &Path,
    inventory: &[String],
    excluded: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>> {
    let modules = inventory
        .iter()
        .filter(|p| p.as_str() == "go.mod" || p.ends_with("/go.mod"))
        .filter_map(|p| Path::new(p).parent())
        .collect::<BTreeSet<_>>();
    if modules.is_empty() {
        return Ok(Vec::new());
    }
    walk_inventory(
        root,
        Some(&|path| {
            is_go_source(path)
                && inventory
                    .binary_search_by(|p| p.as_str().cmp(path))
                    .is_err()
                && Path::new(path).ancestors().any(|dir| modules.contains(dir))
                && !excluded(path)
        }),
    )
}

fn inventory_relative_path<'a>(
    root: &Path,
    path: &'a Path,
    supplemental: bool,
) -> Result<Option<&'a str>> {
    let relative = path
        .strip_prefix(root)
        .context("repository inventory path escaped its root")?;
    match relative.to_str() {
        Some(path) => Ok(Some(path)),
        None if supplemental => Ok(None),
        None => bail!("repository inventory path is not UTF-8"),
    }
}

fn unreadable_descendant(error: &ignore::Error) -> bool {
    use std::io::ErrorKind;

    error.depth().is_some_and(|depth| depth > 0)
        && matches!(
            error.io_error().map(std::io::Error::kind),
            Some(ErrorKind::PermissionDenied | ErrorKind::NotFound | ErrorKind::NotADirectory)
        )
}

fn walk_inventory(
    root: &Path,
    unignored_selection: Option<&dyn Fn(&str) -> bool>,
) -> Result<Vec<String>> {
    let mut builder = WalkBuilder::new(root);
    builder
        .follow_links(false)
        .hidden(false)
        .parents(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .require_git(false)
        .filter_entry({
            let root = root.to_path_buf();
            move |entry| include_fallback_entry(&root, entry)
        });
    let supplemental = unignored_selection.is_some();
    if supplemental {
        // go/packages は Git の対象外のファイルも読む。明示除外との重なりも拾う。
        builder.standard_filters(false);
    }
    let mut paths = BTreeSet::new();
    let mut entry_count = 0_usize;
    let mut total_bytes = 0_usize;
    for entry in builder.build() {
        entry_count = entry_count
            .checked_add(1)
            .context("repository inventory entry count overflow")?;
        if entry_count > MAX_REPOSITORY_INVENTORY_FILES {
            bail!("repository inventory exceeds its closed entry-count limit");
        }
        // 補完走査で開けない子も上限には数える。通常の一覧とルートは常に厳密に扱う。
        let entry = match entry {
            Err(error) if supplemental && unreadable_descendant(&error) => continue,
            other => other.context("failed to inspect repository file inventory")?,
        };
        if entry.path() == root {
            continue;
        }
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() && !file_type.is_symlink() {
            continue;
        }
        let Some(relative) = inventory_relative_path(root, entry.path(), supplemental)? else {
            continue;
        };
        // POSIX の '\' はファイル名の一部。区切りに変換すると別のパスと同一になる。
        #[cfg(windows)]
        let normalized = relative.replace('\\', "/");
        #[cfg(windows)]
        let relative = normalized.as_str();
        if unignored_selection.is_some_and(|matches| !matches(relative)) {
            continue;
        }
        if excluded_relative_path(relative)? {
            continue;
        }
        total_bytes = total_bytes
            .checked_add(relative.len() + 1)
            .context("repository inventory byte count overflow")?;
        if total_bytes > MAX_REPOSITORY_INVENTORY_BYTES {
            bail!("repository inventory exceeds its closed byte limit");
        }
        paths.insert(relative.to_owned());
        if paths.len() > MAX_REPOSITORY_INVENTORY_FILES {
            bail!("repository inventory exceeds its closed file-count limit");
        }
    }
    Ok(paths.into_iter().collect())
}

fn include_fallback_entry(root: &Path, entry: &DirEntry) -> bool {
    if entry.path() == root {
        return true;
    }
    let Some(file_type) = entry.file_type() else {
        return false;
    };
    if !file_type.is_dir() {
        return true;
    }
    let Some(name) = entry.file_name().to_str() else {
        return false;
    };
    if GENERATED_DIRECTORIES.contains(&name) {
        return false;
    }
    // A .git directory or file marks a nested repository/worktree boundary.
    fs::symlink_metadata(entry.path().join(".git")).is_err()
}

fn has_invalid_inventory_chars(relative: &str) -> bool {
    relative.contains('\\') || relative.chars().any(char::is_control)
}

fn excluded_relative_path(relative: &str) -> Result<bool> {
    if relative.is_empty() || has_invalid_inventory_chars(relative) {
        bail!("repository inventory path is not a canonical slash-separated relative path");
    }
    let path = Path::new(relative);
    if path.is_absolute()
        || path.components().any(|component| {
            !matches!(component, Component::Normal(_))
                || component
                    .as_os_str()
                    .to_str()
                    .is_none_or(|name| name.is_empty())
        })
    {
        bail!("repository inventory path is not a canonical relative path");
    }
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| GENERATED_FILES.contains(&name))
    {
        return Ok(true);
    }
    Ok(path.components().any(|component| {
        let Component::Normal(name) = component else {
            return true;
        };
        name.to_str()
            .is_none_or(|name| GENERATED_DIRECTORIES.contains(&name))
    }))
}

pub(crate) fn serialize_repository_inventory(
    root: &Path,
    go_excludes: &[String],
) -> Result<Vec<u8>> {
    let mut inventory = build_repository_file_inventory(root)?;
    if go_excludes.is_empty() {
        return serde_json::to_vec(&inventory).context("failed to serialize repository inventory");
    }
    // Go 専用の拡張。ほかのワーカーの厳密な v1 契約には追加しない。
    #[derive(Serialize)]
    struct GoInventory {
        #[serde(flatten)]
        inventory: RepositoryFileInventory,
        excluded_paths: Vec<String>,
    }
    let matcher = compile_excludes(go_excludes)?;
    let root = root.canonicalize()?;
    let mut excluded_paths = walk_inventory(
        &root,
        Some(&|path| {
            // 通常の一覧にないデータ名だけを読み飛ばす。ソースを黙って落とすと
            // overlay で除外できず、キャッシュの追加入力にも含まれない。
            matcher.matched(path, false).is_ignore()
                && (is_go_source(path) || !has_invalid_inventory_chars(path))
        }),
    )?;
    // スキャンのタスク外から直接ワーカーを呼んだ場合にも同じ条件を適用する。
    let excluded = |path: &str| matcher.matched(path, false).is_ignore();
    inventory.paths.retain(|path| !excluded(path));
    // 生成ディレクトリは走査しないが、go:embed の展開では一致する。参照されている
    // ファイルだけを追加し、ワーカーの展開と go list の両方に除外を適用する。
    let mut directives = go_embed::EmbedDirectives::default();
    let supplemental = supplemental_go_sources(&root, &inventory.paths, &|path| {
        excluded(path) || has_invalid_inventory_chars(path)
    })?;
    for source in inventory.paths.iter().chain(&supplemental) {
        let Err(error) = directives.read_source(&root, source) else {
            continue;
        };
        // 権限がないソースと消えたソースは、ワーカーも展開しない。ほかの失敗では
        // ワーカーだけが読めるため、不完全な除外を渡さずに止める。
        let unavailable = fs::File::open(root.join(source)).is_err_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
            )
        });
        if !unavailable {
            return Err(error).with_context(|| {
                format!("scan exclusions cannot be applied to go:embed directives in {source}")
            });
        }
    }
    excluded_paths.extend(
        directives
            .resolve(&root)?
            .inputs
            .into_iter()
            .filter(|(_, kind)| *kind != go_embed::EmbedInput::Directory)
            .filter_map(|(path, _)| go_embed::inventory_name(&path))
            .filter(|path| excluded(path)),
    );
    excluded_paths.sort();
    excluded_paths.dedup();
    if inventory.paths.len() + excluded_paths.len() > MAX_REPOSITORY_INVENTORY_FILES {
        bail!("repository inventory exceeds its closed file-count limit");
    }
    let bytes = serde_json::to_vec(&GoInventory {
        inventory,
        excluded_paths,
    })?;
    if bytes.len() > MAX_REPOSITORY_INVENTORY_BYTES {
        bail!("repository inventory exceeds its closed byte limit");
    }
    Ok(bytes)
}

pub(crate) fn write_repository_inventory_file(root: &Path) -> Result<tempfile::NamedTempFile> {
    write_worker_inventory_file(root, &[])
}

pub(crate) fn write_worker_inventory_file(
    root: &Path,
    go_excludes: &[String],
) -> Result<tempfile::NamedTempFile> {
    use std::io::Write as _;

    let bytes = serialize_repository_inventory(root, go_excludes)?;
    let mut file = tempfile::Builder::new()
        .prefix("depgraph-repository-inventory-")
        .tempfile()
        .context("failed to create repository inventory file")?;
    file.write_all(&bytes)
        .context("failed to write repository inventory")?;
    file.as_file_mut()
        .flush()
        .context("failed to flush repository inventory")?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, fs};

    use super::*;

    #[test]
    fn scan_exclusions_are_rooted_and_shared_by_discovery_and_worker_inventory() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("fixtures/nested"))?;
        fs::create_dir_all(root.path().join("src/fixtures"))?;
        for path in [
            "fixtures/nested/go.mod",
            "fixtures/a.py",
            "src/fixtures/a.py",
            "skip.py",
        ] {
            fs::write(root.path().join(path), "")?;
        }
        let config = crate::Config::parse("[scan]\nexclude = ['fixtures/**']")?;
        let options = crate::scan::ScanOptions {
            exclude: vec!["skip.py".into()],
            profiles: vec![],
        };
        let inventory: RepositoryFileInventory = options.with_plan(config, |_| {
            assert_eq!(
                crate::worker::detect_adapters(root.path(), false)?,
                [crate::worker::repository::AdapterKind::Python]
            );
            Ok(serde_json::from_slice(&serialize_repository_inventory(
                root.path(),
                &[],
            )?)?)
        })?;
        assert_eq!(inventory.paths, ["src/fixtures/a.py"]);
        assert_eq!(build_repository_file_inventory(root.path())?.paths.len(), 4);
        Ok(())
    }

    #[test]
    fn go_loader_separates_ignored_inputs_from_explicit_exclusions() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("generated"))?;
        fs::write(root.path().join(".gitignore"), "generated/\n")?;
        for path in [
            "go.mod",
            "main.go",
            "generated/keep.pb.go",
            "generated/hide.pb.go",
            "generated/hide.txt",
        ] {
            fs::write(root.path().join(path), "")?;
        }
        let config = crate::Config::parse("[scan]\nexclude = ['generated/hide.*']")?;
        with_inventory_filter(&config, || {
            let bytes = serialize_repository_inventory(root.path(), &config.scan.exclude)?;
            let go: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(
                go["paths"],
                serde_json::json!([".gitignore", "go.mod", "main.go"])
            );
            assert_eq!(
                go["excluded_paths"],
                serde_json::json!(["generated/hide.pb.go", "generated/hide.txt"])
            );
            assert_eq!(
                go_supplemental_sources(root.path())?,
                ["generated/keep.pb.go"]
            );
            Ok(())
        })
    }

    #[test]
    fn go_exclusions_reach_embed_data_in_generated_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("app/target/nested"))?;
        fs::create_dir_all(root.path().join("node_modules"))?;
        fs::write(root.path().join("go.mod"), "module example.test/app\n")?;
        fs::write(
            root.path().join("app/main.go"),
            "package app\n//go:embed target/*.txt target/nested\nvar data embed.FS\n",
        )?;
        for path in [
            "app/target/hide.txt",
            "app/target/keep.txt",
            "app/target/nested/hide.txt",
            "app/target/unreferenced/hide.txt",
            "node_modules/hide.txt",
        ] {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().context("fixture parent")?)?;
            fs::write(path, "data")?;
        }
        let excludes = ["**/hide.txt".to_owned()];
        let bytes = serialize_repository_inventory(root.path(), &excludes)?;
        let go: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(go["paths"], serde_json::json!(["app/main.go", "go.mod"]));
        // 埋め込みが参照しない生成ディレクトリは走査しない。
        assert_eq!(
            go["excluded_paths"],
            serde_json::json!(["app/target/hide.txt", "app/target/nested/hide.txt"])
        );
        Ok(())
    }

    #[test]
    fn go_exclusions_fail_closed_when_directives_cannot_be_read() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("target"))?;
        fs::write(root.path().join("target/hide.txt"), "hidden")?;
        let source = root.path().join("main.go");
        fs::write(&source, "package app\n//go:embed target/*.txt\n")?;
        let excludes = ["target/hide.txt".to_owned()];
        let bytes = serialize_repository_inventory(root.path(), &excludes)?;
        let go: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(go["excluded_paths"], serde_json::json!(["target/hide.txt"]));

        // ワーカーは大きなソースも読む。除外が届かないまま渡さず、原因を示して止める。
        fs::OpenOptions::new()
            .write(true)
            .open(&source)?
            .set_len(64 * 1024 * 1024 + 1)?;
        let error = serialize_repository_inventory(root.path(), &excludes)
            .expect_err("incomplete exclusions must not reach the worker");
        assert!(error.to_string().contains("main.go"), "{error:#}");
        // ソース自体を除外すれば、確認する指示が残らない。
        let excludes = ["target/hide.txt".to_owned(), "main.go".to_owned()];
        let bytes = serialize_repository_inventory(root.path(), &excludes)?;
        let go: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(go["excluded_paths"], serde_json::json!(["main.go"]));
        Ok(())
    }

    #[test]
    fn literal_directory_excludes_descendants_without_broadening_globs() -> Result<()> {
        let remaining = |pattern: &str| -> Result<Vec<String>> {
            let mut config = crate::Config::default();
            config.scan.exclude.push(pattern.into());
            let mut paths = [
                "fixtures/a.py",
                "fixtures/nested/b.py",
                "fixtures2/c.py",
                "src/fixtures/d.py",
            ]
            .map(String::from)
            .to_vec();
            InventoryFilter::new(&config)?.filter(&mut paths)?;
            Ok(paths)
        };
        assert_eq!(
            remaining("fixtures")?,
            ["fixtures2/c.py", "src/fixtures/d.py"]
        );
        assert_eq!(remaining("fixtures/**")?, remaining("fixtures")?);
        assert_eq!(remaining("**/fixtures/**")?, ["fixtures2/c.py"]);
        assert_eq!(
            remaining("fixtures/*")?,
            [
                "fixtures/nested/b.py",
                "fixtures2/c.py",
                "src/fixtures/d.py"
            ]
        );
        Ok(())
    }

    #[test]
    fn unsafe_or_malformed_exclude_rejects_the_entire_config() {
        let invalid = [
            "", "../x", "x/../y", "/tmp/**", "C:/temp", r"x\y", "[bad", "{x,y",
        ];
        let rejected = invalid
            .iter()
            .filter(|glob| {
                crate::Config::parse(&format!("[scan]\nexclude = ['safe/**', '{glob}']")).is_err()
            })
            .count();
        assert_eq!(rejected, invalid.len());
    }

    #[test]
    fn successful_git_inventory_does_not_evaluate_the_fallback() -> Result<()> {
        let fallback_called = Cell::new(false);
        let paths = select_repository_inventory(
            Some(vec!["src/lib.rs".to_owned()]),
            || -> Result<Vec<String>> {
                fallback_called.set(true);
                bail!("fallback must not run after a successful Git inventory")
            },
        )?;

        assert_eq!(paths, ["src/lib.rs"]);
        assert!(!fallback_called.get());
        Ok(())
    }

    #[test]
    fn fallback_inventory_honors_nested_ignores_and_repository_boundaries() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("src/generated"))?;
        fs::create_dir_all(root.path().join("nested/repository/.git"))?;
        fs::write(root.path().join(".gitignore"), "ignored.ts\n")?;
        fs::write(root.path().join("src/.gitignore"), "generated/\n")?;
        fs::write(root.path().join("kept.ts"), "export {};\n")?;
        fs::write(root.path().join("ignored.ts"), "ignored\n")?;
        fs::write(root.path().join("src/generated/ignored.ts"), "ignored\n")?;
        fs::write(
            root.path().join("nested/repository/hidden.go"),
            "package hidden\n",
        )?;

        let inventory = fallback_inventory(root.path())?;
        assert!(inventory.contains(&".gitignore".to_owned()));
        assert!(inventory.contains(&"kept.ts".to_owned()));
        assert!(!inventory.iter().any(|path| path.contains("ignored.ts")));
        assert!(
            !inventory
                .iter()
                .any(|path| path.contains("nested/repository"))
        );
        Ok(())
    }

    #[test]
    fn supplemental_walk_preserves_root_and_link_errors() {
        let denied = |depth| ignore::Error::WithDepth {
            depth,
            err: Box::new(ignore::Error::Io(
                std::io::ErrorKind::PermissionDenied.into(),
            )),
        };
        assert!(unreadable_descendant(&denied(1)));
        assert!(!unreadable_descendant(&denied(0)));
        assert!(!unreadable_descendant(&ignore::Error::WithDepth {
            depth: 1,
            err: Box::new(ignore::Error::Loop {
                ancestor: "root".into(),
                child: "root/loop".into(),
            }),
        }));
    }

    #[test]
    #[cfg(unix)]
    fn only_supplemental_inventory_skips_non_utf8_names() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;

        // 非 UTF-8 名を作成できないファイルシステムでも同じ変換を検証する。
        let root = Path::new("/project");
        let path = root.join(std::ffi::OsStr::from_bytes(b"ignored/\xff.txt"));
        assert_eq!(inventory_relative_path(root, &path, true)?, None);
        assert!(
            inventory_relative_path(root, &path, false)
                .unwrap_err()
                .to_string()
                .contains("UTF-8")
        );
        assert!(inventory_relative_path(root, Path::new("/other/file"), true).is_err());
        Ok(())
    }

    #[test]
    #[cfg(all(unix, not(target_vendor = "apple")))]
    fn supplemental_walk_continues_past_non_utf8_ignored_files() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir(root.join("ignored"))?;
        fs::write(root.join(".gitignore"), "ignored/\n")?;
        fs::write(root.join("go.mod"), "module example.test/app\n")?;
        fs::write(
            root.join(std::ffi::OsStr::from_bytes(b"ignored/\xff.txt")),
            "",
        )?;
        fs::write(root.join("ignored/generated.go"), "package app\n")?;
        fs::write(root.join("ignored/drop.txt"), "data")?;
        assert_eq!(go_supplemental_sources(root)?, ["ignored/generated.go"]);
        let bytes = serialize_repository_inventory(root, &["ignored/*.txt".into()])?;
        let go: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            go["excluded_paths"],
            serde_json::json!(["ignored/drop.txt"])
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn go_exclusions_skip_unrepresentable_ignored_data_names() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let git = Command::new("git")
            .current_dir(&root)
            .args(["init", "-q"])
            .output()?;
        assert_eq!(git.status.code(), Some(0), "{git:?}");
        fs::write(root.join(".gitignore"), "generated/\n")?;
        fs::write(root.join("go.mod"), "module example.test/app\n")?;
        fs::create_dir(root.join("generated"))?;
        for name in [r"a\b.txt", "Icon\r", "hide.go", "hide.txt"] {
            fs::write(root.join("generated").join(name), "")?;
        }
        let excludes = ["generated".into()];
        let bytes = serialize_repository_inventory(&root, &excludes)?;
        let go: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(go["paths"], serde_json::json!([".gitignore", "go.mod"]));
        assert_eq!(
            go["excluded_paths"],
            serde_json::json!(["generated/hide.go", "generated/hide.txt"])
        );

        fs::write(root.join(r"generated/a\b.go"), "package app\n")?;
        assert!(serialize_repository_inventory(&root, &excludes).is_err());
        assert!(go_supplemental_sources(&root).is_err());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn fallback_rejects_a_literal_backslash_before_it_aliases_a_directory() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("src"))?;
        for path in ["package.json", "src/a.ts", r"src\a.ts"] {
            fs::write(root.path().join(path), path)?;
        }
        let error = build_repository_file_inventory(root.path()).unwrap_err();
        assert!(
            error.to_string().contains("canonical slash-separated"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn generated_directories_are_excluded_even_without_ignore_rules() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join(".next/dev/build"))?;
        fs::create_dir_all(root.path().join("src"))?;
        fs::write(
            root.path().join(".next/dev/build/postcss.js"),
            "generated\n",
        )?;
        fs::write(root.path().join("src/app.ts"), "export {};\n")?;

        let inventory = fallback_inventory(root.path())?;
        assert_eq!(inventory, vec!["src/app.ts"]);
        Ok(())
    }

    #[test]
    fn files_that_yarn_generates_are_excluded_even_when_committed() -> Result<()> {
        let root = tempfile::tempdir()?;
        for path in [
            ".pnp.cjs",
            ".pnp.loader.mjs",
            ".yarn/plugins/plugin.cjs",
            ".yarn/releases/yarn-4.19.0.cjs",
            ".yarn/sdks/prettier/package.json",
            "packages/app/.yarn/sdks/prettier/index.cjs",
            "packages/app/index.ts",
        ] {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().context("file without a directory")?)?;
            fs::write(path, "")?;
        }
        let expected = vec![".pnp.cjs", "packages/app/index.ts"];
        assert_eq!(fallback_inventory(root.path())?, expected);

        for args in [&["init", "--quiet"][..], &["add", "--all"]] {
            let status = Command::new("git")
                .arg("-C")
                .arg(root.path())
                .args(args)
                .status()?;
            assert!(status.success());
        }
        let committed = git_inventory(root.path())?.context("not a Git repository")?;
        assert_eq!(committed, expected);
        Ok(())
    }
}
