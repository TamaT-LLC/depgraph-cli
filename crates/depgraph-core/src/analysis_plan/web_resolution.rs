//! Repository-confined TypeScript configuration and locked package witnesses.

use super::{
    AnalysisAdapter, AnalysisDependencyResolution, AnalysisUnit, FileKind, MAX_MANIFEST_BYTES,
    WebResolutionContext, is_within, join_relative, most_specific_executable, parent_directory,
    read_bounded, web_import_package_name,
};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Default)]
struct Paths {
    base_url: Option<String>,
    origin: String,
    patterns: BTreeMap<String, Vec<String>>,
    patterns_defined: bool,
}

impl Paths {
    fn substitutions<'a>(
        &'a self,
        targets: &'a [String],
        wildcard: &'a str,
    ) -> impl Iterator<Item = String> + Clone + 'a {
        let base = self.base_url.as_deref().unwrap_or(&self.origin);
        targets
            .iter()
            .filter_map(move |target| join_relative(base, &target.replace('*', wildcard)))
    }

    /// The bare `*` covers every name, so it counts only when it finds a file.
    fn lead_to(
        &self,
        specifier: &str,
        files: &BTreeMap<String, FileKind>,
        units: &[AnalysisUnit],
    ) -> bool {
        self.patterns.iter().any(|(pattern, targets)| {
            match_alias(pattern, specifier).is_some_and(|(_, wildcard)| {
                pattern != "*"
                    || self
                        .substitutions(targets, wildcard)
                        .any(|path| source_owner(&path, files, units).is_some())
            })
        })
    }
}

/// A config with the parents its `extends` reaches.
#[derive(Clone, Default)]
struct ConfigChain {
    /// Every file read, including the ones that could not be interpreted.
    sources: BTreeSet<String>,
    /// `None` when a part of the chain could not be interpreted.
    paths: Option<Paths>,
    /// The options of the files read, also when `paths` is `None`.
    known_paths: Paths,
}

pub(super) struct WebInputs {
    configs: BTreeMap<String, ConfigChain>,
    locked: BTreeMap<String, BTreeSet<String>>,
}

impl WebInputs {
    pub(super) fn discover(
        root: &Path,
        files: &BTreeMap<String, FileKind>,
        units: &[AnalysisUnit],
        web: &WebResolutionContext<'_>,
    ) -> Result<Self> {
        let mut configs = BTreeMap::new();
        let mut cache = BTreeMap::new();
        let mut locked = BTreeMap::new();
        for path in files.keys() {
            let name = path.rsplit('/').next().unwrap_or(path);
            if matches!(name, "tsconfig.json" | "jsconfig.json") {
                let chain = load_config_chain(
                    root,
                    path,
                    files,
                    units,
                    web,
                    &mut cache,
                    &mut BTreeSet::new(),
                )?;
                configs.insert(path.clone(), chain);
            }
            if name == "pnpm-lock.yaml" || name == "pnpm-lock.yml" {
                let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
                locked.insert(
                    parent_directory(path).to_owned(),
                    pnpm_packages(&String::from_utf8_lossy(&bytes)),
                );
            } else if matches!(name, "package-lock.json" | "npm-shrinkwrap.json") {
                let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    let packages = value["packages"]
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
                        })
                        .collect();
                    locked.insert(parent_directory(path).to_owned(), packages);
                }
            }
        }
        Ok(Self { configs, locked })
    }

    /// The nearest config that encloses `source` and passes `accepts`.
    fn nearest(
        &self,
        source: &str,
        accepts: impl Fn(&ConfigChain) -> bool,
    ) -> Option<&ConfigChain> {
        self.configs
            .iter()
            .filter(|(path, chain)| is_within(source, parent_directory(path)) && accepts(chain))
            .max_by_key(|(path, _)| {
                (
                    parent_directory(path).len(),
                    path.ends_with("tsconfig.json"),
                )
            })
            .map(|(_, chain)| chain)
    }

    /// Path options come from the nearest config that could be interpreted.
    fn paths(&self, source: &str) -> Option<&Paths> {
        self.nearest(source, |chain| chain.paths.is_some())?
            .paths
            .as_ref()
    }

    /// Files of the nearest config, and of the one that `paths` falls back to.
    pub(super) fn config_sources(&self, source: &str) -> impl Iterator<Item = &String> {
        self.nearest(source, |_| true)
            .into_iter()
            .chain(self.nearest(source, |chain| chain.paths.is_some()))
            .flat_map(|chain| &chain.sources)
    }

    /// Files of the package's own configs. The worker reads these for every
    /// package, also when a nested config is nearer to all of its sources.
    pub(super) fn package_config_sources(&self, unit_root: &str) -> impl Iterator<Item = &String> {
        ["tsconfig.json", "jsconfig.json"]
            .into_iter()
            .filter_map(move |name| self.configs.get(&join_relative(unit_root, name)?))
            .flat_map(|chain| &chain.sources)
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

    /// Whether a path alias of the project leads to `specifier`, also when a
    /// part of the config could not be interpreted.
    pub(super) fn has_alias_for(
        &self,
        source: &str,
        specifier: &str,
        files: &BTreeMap<String, FileKind>,
        units: &[AnalysisUnit],
    ) -> bool {
        self.nearest(source, |_| true)
            .into_iter()
            .chain(self.nearest(source, |chain| chain.paths.is_some()))
            .any(|chain| chain.known_paths.lead_to(specifier, files, units))
    }

    pub(super) fn resolve_alias(
        &self,
        source: &str,
        specifier: &str,
        files: &BTreeMap<String, FileKind>,
        units: &[AnalysisUnit],
    ) -> Option<(Option<String>, AnalysisDependencyResolution)> {
        let config = self.paths(source)?;
        let mut matches = config
            .patterns
            .iter()
            .filter_map(|(pattern, targets)| {
                let (length, matched) = match_alias(pattern, specifier)?;
                Some((length, matched, targets))
            })
            .collect::<Vec<_>>();
        matches.sort_by_key(|(length, _, _)| std::cmp::Reverse(*length));
        if let Some((length, wildcard, targets)) = matches.first() {
            if matches.get(1).is_some_and(|(other, _, _)| other == length) {
                return Some((None, AnalysisDependencyResolution::Unknown));
            }
            let paths = config.substitutions(targets, wildcard);
            for path in paths.clone() {
                if let Some(owner) = source_owner(&path, files, units) {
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
        if let Some(base) = &config.base_url
            && let Some(path) = join_relative(base, specifier)
            && let Some(owner) = source_owner(&path, files, units)
        {
            return Some((Some(owner), AnalysisDependencyResolution::Resolved));
        }
        None
    }
}

/// How specific a `paths` pattern is for `specifier`, and the text its `*` stands for.
fn match_alias<'a>(pattern: &str, specifier: &'a str) -> Option<(usize, &'a str)> {
    if pattern == specifier {
        return Some((usize::MAX, ""));
    }
    let (prefix, suffix) = pattern.split_once('*')?;
    if suffix.contains('*') {
        return None;
    }
    let matched = specifier.strip_prefix(prefix)?.strip_suffix(suffix)?;
    Some((prefix.len(), matched))
}

/// The unit of the file that an import of `path` names.
pub(super) fn source_owner(
    path: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
) -> Option<String> {
    source_candidates(path).into_iter().find_map(|path| {
        files
            .contains_key(&path)
            .then(|| {
                most_specific_executable(&path, AnalysisAdapter::Web, units)
                    .map(|unit| unit.id.clone())
            })
            .flatten()
    })
}

/// The files an import of `path` may name, in TypeScript's lookup order.
fn source_candidates(path: &str) -> Vec<String> {
    let mut candidates = vec![path.to_owned()];
    for (extension, typescript) in [
        (".js", ".ts"),
        (".jsx", ".tsx"),
        (".mjs", ".mts"),
        (".cjs", ".cts"),
    ] {
        if let Some(base) = path.strip_suffix(extension) {
            candidates.push(format!("{base}{typescript}"));
        }
    }
    for suffix in [
        ".ts",
        ".tsx",
        ".d.ts",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".json",
        "/index.ts",
        "/index.tsx",
        "/index.d.ts",
        "/index.js",
        "/index.jsx",
    ] {
        candidates.push(format!("{path}{suffix}"));
    }
    candidates
}

fn load_config_chain(
    root: &Path,
    path: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
    web: &WebResolutionContext<'_>,
    cache: &mut BTreeMap<String, ConfigChain>,
    visiting: &mut BTreeSet<String>,
) -> Result<ConfigChain> {
    if let Some(cached) = cache.get(path) {
        return Ok(cached.clone());
    }
    if visiting.len() >= 32 || !visiting.insert(path.to_owned()) {
        return Ok(ConfigChain::default());
    }
    let chain = read_config_chain(root, path, files, units, web, cache, visiting)?;
    visiting.remove(path);
    cache.insert(path.to_owned(), chain.clone());
    Ok(chain)
}

fn read_config_chain(
    root: &Path,
    path: &str,
    files: &BTreeMap<String, FileKind>,
    units: &[AnalysisUnit],
    web: &WebResolutionContext<'_>,
    cache: &mut BTreeMap<String, ConfigChain>,
    visiting: &mut BTreeSet<String>,
) -> Result<ConfigChain> {
    let mut sources = BTreeSet::from([path.to_owned()]);
    let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES)?;
    let Some(value) = jsonc(&bytes) else {
        return Ok(ConfigChain {
            sources,
            ..ConfigChain::default()
        });
    };
    let directory = parent_directory(path);
    let mut config = Paths {
        origin: directory.to_owned(),
        ..Paths::default()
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
    for parent in parents {
        let candidate = if parent.starts_with('.') {
            join_relative(directory, parent)
        } else {
            let owner = most_specific_executable(path, AnalysisAdapter::Web, units);
            let package = web_import_package_name(parent);
            let ids = owner
                .and_then(|owner| web.scopes.get(&owner.id))
                .and_then(|scope| web.name_index.get(&(scope.clone(), package.to_owned())));
            ids.filter(|ids| ids.len() == 1)
                .and_then(|ids| units.iter().find(|unit| unit.id == ids[0]))
                .and_then(|unit| {
                    let suffix = parent.strip_prefix(package)?.trim_start_matches('/');
                    join_relative(
                        &unit.unit_root,
                        if suffix.is_empty() {
                            "tsconfig.json"
                        } else {
                            suffix
                        },
                    )
                })
        };
        let parent_path = candidate.and_then(|candidate| {
            [
                candidate.clone(),
                format!("{candidate}.json"),
                format!("{candidate}/tsconfig.json"),
            ]
            .into_iter()
            .find(|path| files.contains_key(path))
        });
        let Some(parent_path) = parent_path else {
            interpreted = false;
            continue;
        };
        let parent_chain =
            load_config_chain(root, &parent_path, files, units, web, cache, visiting)?;
        sources.extend(parent_chain.sources);
        interpreted &= parent_chain.paths.is_some();
        let parent_config = parent_chain.known_paths;
        if parent_config.base_url.is_some() {
            config.base_url = parent_config.base_url;
        }
        if parent_config.patterns_defined {
            config.patterns_defined = true;
            config.patterns = parent_config.patterns;
            config.origin = parent_config.origin;
        }
    }
    if let Some(base) = value["compilerOptions"]["baseUrl"].as_str() {
        config.base_url = join_relative(directory, base);
        interpreted &= config.base_url.is_some();
    }
    if let Some(patterns) = value["compilerOptions"]["paths"].as_object() {
        config.patterns_defined = true;
        config.patterns = patterns
            .iter()
            .map(|(pattern, values)| {
                (
                    pattern.clone(),
                    values
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                )
            })
            .collect();
        config.origin = directory.to_owned();
    }
    Ok(ConfigChain {
        sources,
        paths: interpreted.then(|| config.clone()),
        known_paths: config,
    })
}

fn local_version(version: &str) -> bool {
    ["file:", "link:", "workspace:", "./", "../"]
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
    let key_line = key_line.trim_end();
    let key = key_line.strip_suffix("{}").unwrap_or(key_line).trim_end();
    let section_indent = below.first().map(|line| indent_of(line));
    key.ends_with(':')
        && !key.contains('{')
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

/// The lines below `importers:`, without blank lines and comments.
fn pnpm_importer_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .skip_while(|line| line.trim_end() != "importers:")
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
    if line.starts_with(['\'', '"']) {
        let quote = line.as_bytes()[0] as char;
        let end = line[1..].find(quote)? + 1;
        return line[end + 1..].starts_with(':').then_some(&line[1..end]);
    }
    line.match_indices(':').find_map(|(at, _)| {
        line.as_bytes()
            .get(at + 1)
            .is_none_or(u8::is_ascii_whitespace)
            .then_some(&line[..at])
    })
}

fn jsonc(bytes: &[u8]) -> Option<Value> {
    let mut clean = bytes.to_vec();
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
    serde_json::from_slice(&clean).ok()
}
