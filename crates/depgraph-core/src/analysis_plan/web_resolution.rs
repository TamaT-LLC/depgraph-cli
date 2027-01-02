//! Repository-confined TypeScript configuration and locked package witnesses.

use super::web_project_files::{FileLists, ProjectFiles, declared_path, referenced_configs};
use super::{
    AnalysisAdapter, AnalysisDependencyResolution, AnalysisUnit, FileKind, MAX_MANIFEST_BYTES,
    REPOSITORY_ROOT, WebResolutionContext, is_pnpm_branch_lockfile, is_within, join_relative,
    most_specific_executable, parent_directory, read_bounded, web_import_package_name,
};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

#[derive(Clone, Default)]
pub(super) struct PathOptions {
    /// The directory of the config that sets `paths`. As in TypeScript 7 and the
    /// worker, the targets start from it, and `baseUrl` has no effect.
    origin: String,
    /// The directory of the config that the chain ends with. `load_project` sets it.
    config_directory: String,
    /// The plan does not try the names that `moduleSuffixes` gives a file.
    /// `load_project` sets it.
    has_module_suffixes: bool,
    /// Shared by every config that inherits it.
    patterns: Rc<BTreeMap<String, Vec<String>>>,
    patterns_defined: bool,
}

/// A config with the parents its `extends` reaches.
#[derive(Clone, Default)]
struct ConfigChain {
    /// Every file read, including the ones that could not be interpreted.
    sources: BTreeSet<String>,
    /// Whether the config itself is valid. Its parents may still be missing.
    is_readable: bool,
    /// Whether the walk through the parents stopped at a cycle or at the depth limit.
    is_cut_short: bool,
    /// `None` when a part of the chain that can decide them could not be interpreted.
    paths: Option<PathOptions>,
    /// The last config of the chain that sets an option decides it. A parent that
    /// was not read may set it too, so the value is empty after one.
    root_dirs: Option<DeclaredStrings>,
    module_suffixes: Option<DeclaredStrings>,
    file_lists: FileLists,
    /// What the config itself references. A child does not inherit it.
    references: Vec<String>,
}

/// The strings of an option as the config in `origin` writes them.
#[derive(Clone, Default)]
struct DeclaredStrings {
    origin: String,
    values: Vec<String>,
}

/// The directories that a relative import treats as one.
pub(super) struct RootDirs {
    directories: Vec<String>,
    has_module_suffixes: bool,
}

struct Project {
    chain: ConfigChain,
    root_dirs: RootDirs,
    files: ProjectFiles,
}

/// A `tsconfig.json` or `jsconfig.json` and the projects that it references.
struct ProjectGroup {
    root: Rc<Project>,
    references: Vec<Rc<Project>>,
}

impl ProjectGroup {
    fn projects(&self) -> impl Iterator<Item = &Project> {
        std::iter::once(&self.root)
            .chain(&self.references)
            .map(Rc::as_ref)
    }

    /// The projects that contain `source`, or the root when none does. The
    /// worker selects the projects of a file in the same way.
    fn projects_of(&self, source: &str) -> Vec<&Project> {
        if self.references.is_empty() {
            return vec![&self.root];
        }
        let containing = self
            .projects()
            .filter(|project| project.chain.is_readable && project.files.contains(source))
            .collect::<Vec<_>>();
        if containing.is_empty() {
            vec![&self.root]
        } else {
            containing
        }
    }
}

pub(super) struct WebInputs {
    /// By the path of the root config.
    project_groups: BTreeMap<String, ProjectGroup>,
    locked: BTreeMap<String, BTreeSet<String>>,
}

impl WebInputs {
    pub(super) fn discover(
        root: &Path,
        files: &BTreeMap<String, FileKind>,
        units: &[AnalysisUnit],
        web: &WebResolutionContext<'_>,
    ) -> Result<Self> {
        let mut project_groups = BTreeMap::new();
        let mut projects = ProjectLoader {
            root,
            files,
            units,
            web,
            chains: BTreeMap::new(),
            projects: BTreeMap::new(),
        };
        let mut locked = BTreeMap::new();
        let mut branch_locked = BTreeMap::<String, BTreeSet<String>>::new();
        for path in files.keys() {
            let name = path.rsplit('/').next().unwrap_or(path);
            if matches!(name, "tsconfig.json" | "jsconfig.json") {
                project_groups.insert(path.clone(), projects.load_group(path)?);
            }
            if name == "pnpm-lock.yaml" || name == "pnpm-lock.yml" {
                let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
                locked.insert(
                    parent_directory(path).to_owned(),
                    pnpm_packages(&String::from_utf8_lossy(&bytes)),
                );
            } else if is_pnpm_branch_lockfile(name) {
                // One that cannot be read may belong to another branch.
                if let Ok(bytes) = read_bounded(root, path, MAX_MANIFEST_BYTES) {
                    let packages = pnpm_packages(&String::from_utf8_lossy(&bytes));
                    branch_locked
                        .entry(parent_directory(path).to_owned())
                        .or_default()
                        .extend(packages);
                }
            } else if matches!(name, "package-lock.json" | "npm-shrinkwrap.json") {
                let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    let mut packages = lockfiles::npm_v1_packages(&value);
                    let by_location = value["packages"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter_map(|(location, metadata)| {
                            if metadata["link"] == true
                                || metadata["resolved"].as_str().is_some_and(local_version)
                            {
                                return None;
                            }
                            let (_, package) = location.rsplit_once("node_modules/")?;
                            (!package.is_empty()).then(|| package.to_owned())
                        });
                    packages.extend(by_location);
                    locked.insert(parent_directory(path).to_owned(), packages);
                }
            }
        }
        lockfiles::add_yarn_and_bun(root, files, &mut locked);
        // The worker picks one by the branch. Any of them tells what is external,
        // and none hides the lockfile of another manager.
        for (directory, packages) in branch_locked {
            locked.entry(directory).or_default().extend(packages);
        }
        Ok(Self {
            project_groups,
            locked,
        })
    }

    /// The nearest config that encloses `source`, with `tsconfig.json` before
    /// `jsconfig.json` in one directory. As in the worker, one that could not
    /// be interpreted still hides the ones further out.
    fn nearest(&self, source: &str) -> Option<(&str, &ProjectGroup)> {
        std::iter::successors(Some(parent_directory(source)), |directory| {
            (*directory != REPOSITORY_ROOT).then(|| parent_directory(directory))
        })
        .find_map(|directory| self.configs_in(directory).next())
    }

    fn configs_in(&self, directory: &str) -> impl Iterator<Item = (&str, &ProjectGroup)> {
        ["tsconfig.json", "jsconfig.json"]
            .into_iter()
            .filter_map(move |name| {
                self.project_groups
                    .get_key_value(&join_relative(directory, name)?)
            })
            .map(|(path, group)| (path.as_str(), group))
    }

    /// Path options for the imports of `source`, from the nearest config and
    /// the projects that it references. `None` stands for a project whose
    /// options are not known.
    pub(super) fn path_options(&self, source: &str) -> Vec<Option<&PathOptions>> {
        self.nearest(source)
            .into_iter()
            .flat_map(|(_, group)| group.projects_of(source))
            .map(|project| project.chain.paths.as_ref())
            .collect()
    }

    /// The `rootDirs` of each project of `source`, and nothing when none has any.
    pub(super) fn root_dirs(&self, source: &str) -> Vec<&RootDirs> {
        let root_dirs = self
            .nearest(source)
            .into_iter()
            .flat_map(|(_, group)| group.projects_of(source))
            .map(|project| &project.root_dirs)
            .collect::<Vec<_>>();
        if root_dirs.iter().all(|roots| roots.directories.is_empty()) {
            return Vec::new();
        }
        root_dirs
    }

    /// Whether `rootDirs` or `moduleSuffixes` can lead a relative path of `source`
    /// to a file that it does not spell.
    pub(super) fn tries_other_paths(&self, source: &str) -> bool {
        self.nearest(source)
            .into_iter()
            .flat_map(|(_, group)| group.projects_of(source))
            .map(|project| &project.root_dirs)
            .any(|roots| roots.has_module_suffixes || !roots.directories.is_empty())
    }

    pub(super) fn source_config(&self, source: &str) -> Option<&str> {
        self.nearest(source).map(|(path, _)| path)
    }

    /// The package's own configs. The worker reads these for every package,
    /// also when a nested config is nearer to all of its sources.
    pub(super) fn package_configs(&self, unit_root: &str) -> impl Iterator<Item = &str> {
        self.configs_in(unit_root).map(|(path, _)| path)
    }

    /// Every file that decides which options a source of the config gets.
    pub(super) fn files_read_for(&self, config: &str) -> impl Iterator<Item = &String> {
        self.project_groups
            .get(config)
            .into_iter()
            .flat_map(ProjectGroup::projects)
            .flat_map(|project| &project.chain.sources)
    }

    pub(super) fn external(&self, owner: &str, package: &str) -> bool {
        let types = if let Some(scoped) = package.strip_prefix('@') {
            format!("@types/{}", scoped.replace('/', "__"))
        } else {
            format!("@types/{package}")
        };
        self.locked
            .iter()
            .filter(|(directory, _)| is_within(owner, directory))
            .max_by_key(|(directory, _)| directory.len())
            .is_some_and(|(_, packages)| packages.contains(package) || packages.contains(&types))
    }
}

/// Every project of the source counts, and one without the alias means the unit
/// that `named` finds for the package name. When they do not all name one
/// owner, or one has unknown options, no single unit is the target.
pub(super) fn resolve_alias(
    path_options: &[Option<&PathOptions>],
    specifier: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
    named: impl Fn() -> Option<String>,
) -> Option<AliasTarget> {
    let targets = path_options
        .iter()
        .map(|paths| paths.map(|paths| paths.resolve(specifier, files, units)))
        .collect::<Vec<_>>();
    let mut found = targets.iter().flatten().flatten();
    if !found.clone().any(|(owner, _)| owner.is_some()) {
        return found.next().cloned();
    }
    let owners = targets
        .into_iter()
        .map(|target| target?.map_or_else(&named, |(owner, _)| owner))
        .collect::<BTreeSet<_>>();
    Some(shared_owner(owners))
}

/// The owner that every project names.
fn shared_owner(owners: BTreeSet<Option<String>>) -> AliasTarget {
    let mut owners = owners.into_iter();
    match (owners.next(), owners.next()) {
        (Some(Some(owner)), None) => (Some(owner), AnalysisDependencyResolution::Resolved),
        _ => (None, AnalysisDependencyResolution::Unknown),
    }
}

/// The unit that owns what an alias names, when the alias has a target.
type AliasTarget = (Option<String>, AnalysisDependencyResolution);

impl PathOptions {
    fn resolve(
        &self,
        specifier: &str,
        files: &BTreeMap<String, FileKind>,
        units: &[AnalysisUnit],
    ) -> Option<AliasTarget> {
        let mut matches = self
            .patterns
            .iter()
            .filter_map(|(pattern, targets)| {
                if pattern == specifier {
                    return Some((usize::MAX, "", targets));
                }
                let (prefix, suffix) = pattern.split_once('*')?;
                if suffix.contains('*') {
                    return None;
                }
                let matched = specifier.strip_prefix(prefix)?.strip_suffix(suffix)?;
                Some((prefix.len(), matched, targets))
            })
            .collect::<Vec<_>>();
        matches.sort_by_key(|(length, _, _)| std::cmp::Reverse(*length));
        if let Some((length, wildcard, targets)) = matches.first() {
            if matches.get(1).is_some_and(|(other, _, _)| other == length) {
                return Some((None, AnalysisDependencyResolution::Unknown));
            }
            let paths = targets.iter().filter_map(|target| {
                let target = target.replace('*', wildcard);
                declared_path(&self.config_directory, &self.origin, &target)
            });
            for (index, path) in paths.clone().enumerate() {
                if let Some(owner) = source_owner(&path, files, units) {
                    // An earlier target may have the file under a suffixed name.
                    let is_elsewhere = |earlier: String| {
                        most_specific_executable(&earlier, AnalysisAdapter::Web, units)
                            .is_none_or(|unit| unit.id != owner)
                    };
                    if self.has_module_suffixes && paths.clone().take(index).any(is_elsewhere) {
                        return Some((None, AnalysisDependencyResolution::Unknown));
                    }
                    return Some((Some(owner), AnalysisDependencyResolution::Resolved));
                }
            }
            // TypeScript falls back to ordinary resolution when no substitution
            // names a file, so a runtime-provided module reaches the runtime.
            if super::web_imports::runtime_provided_module(specifier)
                && !paths
                    .flat_map(|path| source_candidates(&path))
                    .any(|path| files.contains_key(&path))
            {
                return None;
            }
            return Some((None, AnalysisDependencyResolution::Unknown));
        }
        None
    }
}

/// The unit that a relative import reaches only through `rootDirs`. `None` when
/// they do not matter, so that the path itself decides. As for an alias, no
/// single unit is the target when the projects do not all name one.
pub(super) fn resolve_in_root_dirs(
    root_dirs: &[&RootDirs],
    source: &str,
    specifier: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
) -> Option<AliasTarget> {
    if root_dirs.is_empty() {
        return None;
    }
    let specifier = specifier.split(['?', '#']).next()?;
    let path = join_relative(parent_directory(source), specifier)?;
    let owner_of =
        |path: &str, lookup| owner_of_first_file(worker_candidates(path, lookup), files, units);
    if owner_of(&path, WorkerLookup::Types).is_some() {
        return None;
    }
    // The path itself comes first, and then the same one in the other directories.
    let paths = root_dirs
        .iter()
        .map(|roots| {
            let mut paths = vec![path.clone()];
            paths.extend(paths_in_other_root_dirs(&path, &roots.directories));
            paths
        })
        .collect::<Vec<_>>();
    let unit_of = |path: &str| {
        most_specific_executable(path, AnalysisAdapter::Web, units).map(|unit| unit.id.as_str())
    };
    let own = unit_of(&path);
    if paths.iter().flatten().all(|other| unit_of(other) == own) {
        return None;
    }
    let extension = path.rsplit_once('.').map_or("", |(_, extension)| extension);
    let lower_case = extension.to_ascii_lowercase();
    // `files` leaves out an image, so its path decides.
    let is_asset = ASSET_EXTENSIONS.contains(&extension);
    // The plan reads neither a suffixed name nor the entry in the manifest of a
    // directory, and `files` leaves out a script with an upper-case extension.
    let has_unread_name = root_dirs.iter().any(|roots| roots.has_module_suffixes)
        || (extension != lower_case && matches!(lower_case.as_str(), "js" | "jsx" | "mjs" | "cjs"))
        || paths
            .iter()
            .flatten()
            .any(|directory| files.contains_key(&format!("{directory}/package.json")));
    if !is_asset && has_unread_name {
        return Some((None, AnalysisDependencyResolution::Unknown));
    }
    let owners_for = |lookup| {
        paths
            .iter()
            .map(|paths| paths.iter().find_map(|path| owner_of(path, lookup)))
            .collect::<BTreeSet<_>>()
    };
    let mut owners = owners_for(WorkerLookup::Runtime);
    if owners.iter().all(Option::is_none) {
        return None;
    }
    // The plan does not tell apart an import for types, which may find another file.
    let of_types = owners_for(WorkerLookup::Types);
    owners.extend(of_types.into_iter().filter(Option::is_some));
    Some(shared_owner(owners))
}

/// The assets that the worker takes for files without types.
const ASSET_EXTENSIONS: [&str; 16] = [
    "css", "scss", "sass", "less", "svg", "png", "jpg", "jpeg", "gif", "webp", "avif", "ico",
    "woff", "woff2", "ttf", "otf",
];

/// `path` in every directory of `root_dirs` but the one that contains it.
fn paths_in_other_root_dirs(path: &str, root_dirs: &[String]) -> Vec<String> {
    let Some(containing) = root_dirs
        .iter()
        .filter(|directory| is_within(path, directory))
        .max_by_key(|directory| (*directory != REPOSITORY_ROOT, directory.len()))
    else {
        return Vec::new();
    };
    let relative = if containing == REPOSITORY_ROOT {
        path
    } else {
        path[containing.len()..].trim_start_matches('/')
    };
    root_dirs
        .iter()
        .filter(|directory| *directory != containing)
        .filter_map(|directory| join_relative(directory, relative))
        .collect()
}

/// The unit of the file that an import of `path` names.
pub(super) fn source_owner(
    path: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
) -> Option<String> {
    owner_of_first_file(source_candidates(path), files, units)
}

fn owner_of_first_file(
    candidates: Vec<String>,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
) -> Option<String> {
    candidates.into_iter().find_map(|path| {
        files
            .contains_key(&path)
            .then(|| {
                most_specific_executable(&path, AnalysisAdapter::Web, units)
                    .map(|unit| unit.id.clone())
            })
            .flatten()
    })
}

/// What a relative import may load whose extension is not one of a script.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerLookup {
    /// Also `.json` and `.astro` files, and the file with the name itself.
    Runtime,
    Types,
}

/// Exactly the files that the worker tries for a relative import of `path`, as
/// `fileBaseCandidates` in `imports.ts` lists them. A file that only
/// [`source_candidates`] has must not hide one in another root directory.
fn worker_candidates(path: &str, lookup: WorkerLookup) -> Vec<String> {
    let name_start = path.rfind('/').map_or(0, |index| index + 1);
    let (stem, extension) = match path[name_start..].rfind('.') {
        Some(dot) if dot > 0 => path.split_at(name_start + dot),
        _ => (path, ""),
    };
    let lower_case = extension.to_ascii_lowercase();
    let substitutes: &[&str] = match lower_case.as_str() {
        ".js" => &[".ts", ".tsx", ".d.ts", ".js", ".jsx"],
        ".jsx" => &[".tsx", ".ts", ".d.ts", ".jsx", ".js"],
        ".mjs" => &[".mts", ".d.mts", ".mjs"],
        ".cjs" => &[".cts", ".d.cts", ".cjs"],
        ".ts" | ".tsx" | ".mts" | ".cts" | ".json" | ".astro" => return vec![path.to_owned()],
        _ => {
            let extensions: &[&str] = match lookup {
                WorkerLookup::Runtime => {
                    &[".ts", ".tsx", ".d.ts", ".js", ".jsx", ".json", ".astro"]
                }
                WorkerLookup::Types => &[".ts", ".tsx", ".d.ts", ".js", ".jsx"],
            };
            let appended = ["", "/index"].into_iter().flat_map(|index| {
                extensions
                    .iter()
                    .map(move |extension| format!("{path}{index}{extension}"))
            });
            // A file without any extension is not tried.
            let named =
                (lookup == WorkerLookup::Runtime && !extension.is_empty()).then(|| path.to_owned());
            return named.into_iter().chain(appended).collect();
        }
    };
    substitutes
        .iter()
        .map(|substitute| {
            if *substitute == lower_case {
                path.to_owned()
            } else {
                format!("{stem}{substitute}")
            }
        })
        .collect()
}

/// The files an import of `path` may name, in TypeScript's lookup order.
/// The worker also looks for `.astro` files.
fn source_candidates(path: &str) -> Vec<String> {
    let mut candidates = file_candidates(path);
    for extension in ["ts", "tsx", "d.ts", "js", "jsx", "astro"] {
        candidates.push(format!("{path}/index.{extension}"));
    }
    candidates
}

/// `path`, its source when it names compiled output, and `path` with an extension.
pub(super) fn file_candidates(path: &str) -> Vec<String> {
    let mut candidates = vec![path.to_owned()];
    for (extension, source) in [
        (".js", ".ts"),
        (".js", ".tsx"),
        (".js", ".d.ts"),
        (".js", ".jsx"),
        (".jsx", ".tsx"),
        (".jsx", ".ts"),
        (".jsx", ".d.ts"),
        (".jsx", ".js"),
        (".mjs", ".mts"),
        (".mjs", ".d.mts"),
        (".cjs", ".cts"),
        (".cjs", ".d.cts"),
    ] {
        if let Some(base) = path.strip_suffix(extension) {
            candidates.push(format!("{base}{source}"));
        }
    }
    for extension in [
        ".ts", ".tsx", ".d.ts", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json", ".astro",
    ] {
        candidates.push(format!("{path}{extension}"));
    }
    candidates
}

/// The inventory also has symlinks, which neither the planner nor the worker reads.
fn is_regular_file(root: &Path, files: &BTreeMap<String, FileKind>, path: &str) -> bool {
    files.contains_key(path)
        && std::fs::symlink_metadata(root.join(path)).is_ok_and(|metadata| metadata.is_file())
}

/// What an `extends` entry leads to.
#[derive(Default)]
struct ParentConfig {
    /// Of the package that has the parent. It can decide which file is meant.
    manifest: Option<String>,
    path: Option<String>,
}

/// Reads configs, each once.
struct ProjectLoader<'a> {
    root: &'a Path,
    files: &'a BTreeMap<String, FileKind>,
    units: &'a [AnalysisUnit],
    web: &'a WebResolutionContext<'a>,
    chains: BTreeMap<String, ConfigChain>,
    projects: BTreeMap<String, Rc<Project>>,
}

impl ProjectLoader<'_> {
    fn load_group(&mut self, path: &str) -> Result<ProjectGroup> {
        let root = self.load_project(path)?;
        let references = root
            .chain
            .references
            .iter()
            .filter(|reference| is_regular_file(self.root, self.files, reference))
            .collect::<Vec<_>>();
        let references = references
            .into_iter()
            .map(|reference| self.load_project(reference))
            .collect::<Result<_>>()?;
        Ok(ProjectGroup { root, references })
    }

    fn load_project(&mut self, path: &str) -> Result<Rc<Project>> {
        if let Some(project) = self.projects.get(path) {
            return Ok(Rc::clone(project));
        }
        let mut chain = self.load_chain(path, &mut BTreeSet::new())?;
        let has_module_suffixes = chain
            .module_suffixes
            .iter()
            .flat_map(|declared| &declared.values)
            .any(|suffix| !suffix.is_empty());
        if let Some(paths) = &mut chain.paths {
            paths.has_module_suffixes = has_module_suffixes;
            paths.config_directory = parent_directory(path).to_owned();
        }
        let files = chain.file_lists.project_files(parent_directory(path));
        let root_dirs = chain.root_dirs.iter().flat_map(|declared| {
            declared
                .values
                .iter()
                .filter_map(|value| declared_path(parent_directory(path), &declared.origin, value))
        });
        let project = Rc::new(Project {
            root_dirs: RootDirs {
                directories: root_dirs.collect(),
                has_module_suffixes,
            },
            chain,
            files,
        });
        self.projects.insert(path.to_owned(), Rc::clone(&project));
        Ok(project)
    }

    fn load_chain(&mut self, path: &str, visiting: &mut BTreeSet<String>) -> Result<ConfigChain> {
        if let Some(cached) = self.chains.get(path) {
            return Ok(cached.clone());
        }
        if visiting.len() >= 32 || !visiting.insert(path.to_owned()) {
            return Ok(ConfigChain {
                is_cut_short: true,
                ..ConfigChain::default()
            });
        }
        let chain = self.read_chain(path, visiting)?;
        visiting.remove(path);
        self.chains.insert(path.to_owned(), chain.clone());
        Ok(chain)
    }

    /// What the config at `path` extends, with the files that decide it.
    fn parent_config(&self, path: &str, parent: &str) -> ParentConfig {
        let parent = &parent.replace('\\', "/");
        if parent.starts_with('.') {
            let named = join_relative(parent_directory(path), parent);
            return ParentConfig {
                manifest: None,
                path: named
                    .and_then(|named| self.first_file([named.clone(), format!("{named}.json")])),
            };
        }
        let package = web_import_package_name(parent);
        let Some(unit) = self.config_package(path, package) else {
            return ParentConfig::default();
        };
        let subpath = parent[package.len()..].trim_start_matches('/');
        ParentConfig {
            manifest: join_relative(&unit.unit_root, "package.json"),
            path: self.packaged_config(&unit.unit_root, subpath),
        }
    }

    /// The package of the same workspace as the config at `path`.
    fn config_package(&self, path: &str, package: &str) -> Option<&AnalysisUnit> {
        // A workspace root without sources of its own is not executable.
        let owners = self.units.iter().filter(|unit| {
            unit.adapter == AnalysisAdapter::Web && is_within(path, &unit.unit_root)
        });
        let owner =
            owners.max_by_key(|unit| (unit.unit_root != REPOSITORY_ROOT, unit.unit_root.len()))?;
        let scope = self.web.scopes.get(&owner.id)?;
        let ids = self
            .web
            .name_index
            .get(&(scope.clone(), package.to_owned()))?;
        // Package managers do not link the workspace root.
        let mut members = self
            .units
            .iter()
            .filter(|unit| ids.contains(&unit.id) && unit.unit_root != *scope);
        let member = members.next()?;
        members.next().is_none().then_some(member)
    }

    /// The file of a workspace package that `extends` names. There is none when
    /// `exports` does not name one as a string, or names one outside the
    /// package: its conditions and patterns are not read. `packageConfigNames`
    /// in the worker applies the same rule.
    fn packaged_config(&self, unit_root: &str, subpath: &str) -> Option<String> {
        let manifest = join_relative(unit_root, "package.json")
            .and_then(|path| read_bounded(self.root, &path, MAX_MANIFEST_BYTES).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or_default();
        let names = match (&manifest["exports"], subpath) {
            (Value::Null, _) => {
                let declared = manifest["tsconfig"].as_str().unwrap_or_default();
                let name = [subpath, declared, "tsconfig.json"]
                    .into_iter()
                    .find(|name| !name.is_empty())?;
                vec![
                    name.to_owned(),
                    format!("{name}.json"),
                    format!("{name}/tsconfig.json"),
                ]
            }
            (Value::String(target), "") => vec![exported_path(target)?],
            (exports, "") => vec![exported_path(exports["."].as_str()?)?],
            (exports, _) => vec![exported_path(exports[format!("./{subpath}")].as_str()?)?],
        };
        self.first_file(
            names
                .iter()
                .filter_map(|name| join_relative(unit_root, &name.replace('\\', "/"))),
        )
    }

    fn first_file(&self, paths: impl IntoIterator<Item = String>) -> Option<String> {
        paths
            .into_iter()
            .find(|path| is_regular_file(self.root, self.files, path))
    }

    fn read_chain(&mut self, path: &str, visiting: &mut BTreeSet<String>) -> Result<ConfigChain> {
        let mut sources = BTreeSet::from([path.to_owned()]);
        let bytes = read_bounded(self.root, path, MAX_MANIFEST_BYTES)?;
        let Some(value) = jsonc(&bytes) else {
            return Ok(ConfigChain {
                sources,
                ..ConfigChain::default()
            });
        };
        let directory = parent_directory(path);
        let mut config = PathOptions {
            origin: directory.to_owned(),
            ..PathOptions::default()
        };
        let parents = value["extends"]
            .as_str()
            .map(|parent| vec![parent])
            .unwrap_or_else(|| {
                value["extends"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect()
            });
        // An unreadable parent does not end the walk: the worker reads every one.
        let mut interpreted = true;
        let mut is_cut_short = false;
        let mut inherited_lists = FileLists::default();
        let mut root_dirs = None;
        let mut module_suffixes = None;
        for parent in parents {
            let parent = self.parent_config(path, parent);
            sources.extend(parent.manifest);
            let Some(parent_path) = parent.path else {
                interpreted = false;
                root_dirs = Some(DeclaredStrings::default());
                module_suffixes = Some(DeclaredStrings::default());
                continue;
            };
            let parent_chain = self.load_chain(&parent_path, visiting)?;
            sources.extend(parent_chain.sources);
            is_cut_short |= parent_chain.is_cut_short;
            inherited_lists = inherited_lists.overridden_by(parent_chain.file_lists);
            let unread = (!parent_chain.is_readable).then(DeclaredStrings::default);
            root_dirs = parent_chain.root_dirs.or(unread.clone()).or(root_dirs);
            module_suffixes = parent_chain.module_suffixes.or(unread).or(module_suffixes);
            let Some(parent_config) = parent_chain.paths else {
                interpreted = false;
                continue;
            };
            if parent_config.patterns_defined {
                // These replace whatever an earlier parent sets, read or not.
                interpreted = true;
                config.patterns_defined = true;
                config.patterns = parent_config.patterns;
                config.origin = parent_config.origin;
            }
        }
        if let Some(patterns) = declared_patterns(&value) {
            // These replace whatever a parent sets, read or not.
            interpreted = true;
            config.patterns_defined = true;
            config.patterns = Rc::new(patterns);
            config.origin = directory.to_owned();
        }
        Ok(ConfigChain {
            sources,
            is_readable: true,
            is_cut_short,
            // TypeScript rejects a config that extends itself, so its options stay unknown.
            paths: (interpreted && !is_cut_short).then_some(config),
            root_dirs: declared_strings(directory, &value, "rootDirs").or(root_dirs),
            module_suffixes: declared_strings(directory, &value, "moduleSuffixes")
                .or(module_suffixes),
            file_lists: inherited_lists.overridden_by(FileLists::read(directory, &value)),
            references: referenced_configs(directory, &value),
        })
    }
}

/// The strings of a compiler option that the config itself sets. Any other value
/// than an array, such as `null`, takes the inherited ones away.
fn declared_strings(directory: &str, config: &Value, option: &str) -> Option<DeclaredStrings> {
    let value = config["compilerOptions"].get(option)?;
    let strings = value.as_array().into_iter().flatten();
    Some(DeclaredStrings {
        origin: directory.to_owned(),
        values: strings
            .filter_map(Value::as_str)
            .map(|value| value.replace('\\', "/"))
            .collect(),
    })
}

/// The target when `exports` may name it, which is only a path inside the package.
fn exported_path(target: &str) -> Option<String> {
    let decoded = target.to_ascii_lowercase().replace("%2e", ".");
    let is_inside = !decoded.contains(['\\', '\0'])
        && !decoded.contains("%2f")
        && !decoded.contains("%5c")
        && !decoded
            .strip_prefix("./")?
            .split('/')
            .any(|segment| ["", ".", "..", "node_modules"].contains(&segment));
    is_inside.then(|| target.to_owned())
}

/// The `paths` that the config itself sets.
fn declared_patterns(config: &Value) -> Option<BTreeMap<String, Vec<String>>> {
    let paths = config["compilerOptions"]["paths"].as_object()?;
    let patterns = paths.iter().map(|(pattern, values)| {
        let targets = values.as_array().into_iter().flatten();
        let targets = targets.filter_map(Value::as_str);
        let targets = targets.map(|target| target.replace('\\', "/"));
        (pattern.clone(), targets.collect())
    });
    Some(patterns.collect())
}

mod lockfiles;

fn local_version(version: &str) -> bool {
    [
        "file:",
        "link:",
        "portal:",
        "root:",
        "workspace:",
        "./",
        "../",
    ]
    .iter()
    .any(|prefix| version.starts_with(prefix))
}

/// The lines that lock the application. pnpm puts an environment document,
/// which locks pnpm itself and its config dependencies, between a leading
/// `---` and the next one. A leading document that locks an application stays.
/// `pnpmApplicationLines` in the Web worker applies the same rule.
fn pnpm_application_lines(text: &str) -> Vec<&str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().collect::<Vec<_>>();
    let end = leading_document_end(&lines);
    if is_pnpm_environment_document(&lines[..end]) {
        lines.split_off(end)
    } else {
        lines
    }
}

/// Where the document that a leading `---` opens ends, or 0 without that marker.
fn leading_document_end(lines: &[&str]) -> usize {
    let first = lines.iter().position(|line| !is_pnpm_ignorable_line(line));
    let Some(start) = first.filter(|&start| is_yaml_document_start(lines[start])) else {
        return 0;
    };
    (start + 1..lines.len())
        .find(|&index| is_yaml_document_start(lines[index]))
        .unwrap_or(lines.len())
}

fn is_yaml_document_start(line: &str) -> bool {
    line.strip_prefix("---")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

/// A lockfile document whose importers declare no application dependencies.
fn is_pnpm_environment_document(lines: &[&str]) -> bool {
    let importer_lines = pnpm_importer_lines(lines);
    let Some(importer_indent) = importer_lines.first().map(|line| indent_of(line)) else {
        return false;
    };
    importer_lines
        .chunk_by(|_, next| indent_of(next) > importer_indent)
        .all(has_no_application_section)
}

/// Checks the lines of one importer: its own key, then everything below it.
/// Only the keys directly below an importer are sections: a package can have the
/// name of one. An inline mapping that is not empty can hold any section.
fn has_no_application_section(importer_lines: &[&str]) -> bool {
    let [key_line, below @ ..] = importer_lines else {
        return true;
    };
    let section_indent = below.first().map(|line| indent_of(line));
    has_empty_yaml_value(key_line.trim_start())
        && !below.iter().any(|line| {
            let section = line.trim_start();
            Some(indent_of(line)) == section_indent
                && (section.starts_with('{')
                    || matches!(
                        yaml_key(section),
                        Some("dependencies" | "devDependencies" | "optionalDependencies")
                    ))
        })
}

/// The lines below `importers:`, without blank lines and comment lines.
fn pnpm_importer_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .skip_while(|line| !(line.starts_with("importers:") && has_empty_yaml_value(line)))
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with([' ', '\t', '#']))
        .filter(|line| !is_pnpm_ignorable_line(line))
        .collect()
}

fn is_pnpm_ignorable_line(line: &str) -> bool {
    let line = line.trim_start();
    line.is_empty() || line.starts_with('#')
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn pnpm_packages(text: &str) -> BTreeSet<String> {
    let mut in_packages = false;
    let mut packages = BTreeSet::new();
    for line in pnpm_application_lines(text) {
        if !line.starts_with(' ') && !line.trim().is_empty() && !line.starts_with('#') {
            in_packages = line.trim() == "packages:" || line.trim() == "snapshots:";
            continue;
        }
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let Some(key) = yaml_key(line.trim()) else {
            continue;
        };
        let key = key.trim_start_matches('/');
        let search = usize::from(key.starts_with('@'));
        let Some(separator) = key[search..].find('@').map(|at| at + search) else {
            continue;
        };
        let (name, version) = (&key[..separator], &key[separator + 1..]);
        if !name.is_empty() && !local_version(version) {
            packages.insert(name.to_owned());
        }
    }
    packages
}

fn yaml_key(line: &str) -> Option<&str> {
    yaml_entry(line).map(|(key, _)| key)
}

/// The key of a mapping entry, without quotes, and everything after its `:`.
fn yaml_entry(line: &str) -> Option<(&str, &str)> {
    if let Some(quote @ ('\'' | '"')) = line.chars().next() {
        let (key, rest) = split_quoted_scalar(&line[1..], quote)?;
        return Some((key, rest.trim_start().strip_prefix(':')?));
    }
    line.match_indices(':').find_map(|(at, _)| {
        let value = &line[at + 1..];
        value
            .as_bytes()
            .first()
            .is_none_or(u8::is_ascii_whitespace)
            .then_some((line[..at].trim_end(), value))
    })
}

/// Splits after an opening quote: the scalar, still escaped, and what follows it.
fn split_quoted_scalar(text: &str, quote: char) -> Option<(&str, &str)> {
    let mut chars = text.char_indices().peekable();
    while let Some((at, next)) = chars.next() {
        let escapes_next = match quote {
            '"' => next == '\\',
            _ => next == quote && chars.peek().is_some_and(|&(_, after)| after == quote),
        };
        if escapes_next {
            chars.next();
        } else if next == quote {
            return Some((&text[..at], &text[at + 1..]));
        }
    }
    None
}

/// Whether a line is a key with no value on it, or with `{}`. A comment can follow.
fn has_empty_yaml_value(line: &str) -> bool {
    !line.starts_with('{')
        && yaml_entry(line).is_some_and(|(_, value)| {
            let rest = value.trim_start().strip_prefix("{}").unwrap_or(value);
            // Without a space before it, a `#` is not a comment.
            is_pnpm_ignorable_line(rest) && !rest.starts_with('#')
        })
}

fn jsonc(bytes: &[u8]) -> Option<Value> {
    let mut clean = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .to_vec();
    let mut at = 0;
    let mut quoted = false;
    while at < clean.len() {
        if quoted {
            if clean[at] == b'\\' {
                at += 2;
                continue;
            }
            if clean[at] == b'"' {
                quoted = false;
            }
        } else if clean[at] == b'"' {
            quoted = true;
        } else if clean.get(at..at + 2) == Some(b"//") {
            while at < clean.len() && clean[at] != b'\n' {
                clean[at] = b' ';
                at += 1;
            }
            continue;
        } else if clean.get(at..at + 2) == Some(b"/*") {
            clean[at] = b' ';
            clean[at + 1] = b' ';
            at += 2;
            while at + 1 < clean.len() && &clean[at..at + 2] != b"*/" {
                clean[at] = b' ';
                at += 1;
            }
            if at + 1 >= clean.len() {
                return None;
            }
            clean[at] = b' ';
            clean[at + 1] = b' ';
            at += 2;
            continue;
        }
        at += 1;
    }
    quoted = false;
    at = 0;
    while at < clean.len() {
        if quoted {
            if clean[at] == b'\\' {
                at += 2;
                continue;
            }
            if clean[at] == b'"' {
                quoted = false;
            }
        } else if clean[at] == b'"' {
            quoted = true;
        } else if clean[at] == b','
            && clean[at + 1..]
                .iter()
                .find(|byte| !byte.is_ascii_whitespace())
                .is_some_and(|byte| matches!(byte, b'}' | b']'))
        {
            clean[at] = b' ';
        }
        at += 1;
    }
    // As in TypeScript and the worker, a config without any token sets nothing.
    if clean.trim_ascii().is_empty() {
        return Some(Value::Object(serde_json::Map::new()));
    }
    // Like the worker, reject `[]` and `null`, which would contain every file by default.
    serde_json::from_slice(&clean).ok().filter(Value::is_object)
}
