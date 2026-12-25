//! Which files a TypeScript project contains, by `files`, `include` and `exclude`.
//!
//! `typescript-project-files.ts` in the Web worker applies the same rules, and
//! both run the cases of `typescript-project-files.json`.

use super::{REPOSITORY_ROOT, join_relative, segment_matches};
use serde_json::Value;
use std::collections::BTreeSet;

const CONFIG_DIRECTORY_VARIABLE: &str = "${configDir}";
/// Directories that a wildcard in `include` never enters.
const IMPLICITLY_EXCLUDED: [&str; 3] = ["node_modules", "bower_components", "jspm_packages"];

/// The lists that a config sets, each inherited on its own.
#[derive(Clone, Default)]
pub(super) struct FileLists {
    files: Option<Vec<PathPattern>>,
    include: Option<Vec<PathPattern>>,
    exclude: Option<Vec<PathPattern>>,
}

/// A pattern as written, with the directory of the config that declares it.
#[derive(Clone)]
struct PathPattern {
    directory: String,
    pattern: String,
}

impl FileLists {
    /// The lists that a config itself sets.
    pub(super) fn read(directory: &str, config: &Value) -> Self {
        let declared = |option: &str| {
            let patterns = config[option].as_array()?.iter().filter_map(Value::as_str);
            Some(
                patterns
                    .map(|pattern| PathPattern {
                        directory: directory.to_owned(),
                        pattern: pattern.replace('\\', "/"),
                    })
                    .collect(),
            )
        };
        Self {
            files: declared("files"),
            include: declared("include"),
            exclude: declared("exclude"),
        }
    }

    /// Lets the lists of a later config in the chain replace the earlier ones.
    pub(super) fn overridden_by(self, later: Self) -> Self {
        Self {
            files: later.files.or(self.files),
            include: later.include.or(self.include),
            exclude: later.exclude.or(self.exclude),
        }
    }

    /// The files of the project whose own config is in `config_directory`.
    pub(super) fn project_files(&self, config_directory: &str) -> ProjectFiles {
        let resolve = |patterns: &Option<Vec<PathPattern>>| {
            patterns
                .iter()
                .flatten()
                .filter_map(|pattern| pattern.segments(config_directory))
                .collect::<Vec<_>>()
        };
        let include = if self.include.is_none() && self.files.is_none() {
            Vec::from_iter(repository_segments(config_directory, "**/*"))
        } else {
            resolve(&self.include)
        };
        ProjectFiles {
            listed: resolve(&self.files)
                .iter()
                .map(|segments| segments.join("/"))
                .collect(),
            included: include.into_iter().filter_map(include_pattern).collect(),
            excluded: resolve(&self.exclude),
        }
    }
}

impl PathPattern {
    /// `None` for a path outside the repository, which matches no file of it.
    fn segments(&self, config_directory: &str) -> Option<Vec<String>> {
        let (directory, pattern) = match self.pattern.strip_prefix(CONFIG_DIRECTORY_VARIABLE) {
            Some(rest) => (config_directory, rest.trim_start_matches('/')),
            None => (self.directory.as_str(), self.pattern.as_str()),
        };
        repository_segments(directory, pattern)
    }
}

fn repository_segments(directory: &str, path: &str) -> Option<Vec<String>> {
    let joined = join_relative(directory, path)?;
    let segments = joined
        .split('/')
        .filter(|segment| *segment != REPOSITORY_ROOT);
    Some(segments.map(str::to_owned).collect())
}

/// As in TypeScript, `src` means `src/**/*`, and an `include` that ends in
/// `**` matches nothing.
fn include_pattern(mut segments: Vec<String>) -> Option<Vec<String>> {
    match segments.last() {
        Some(last) if last == "**" => return None,
        Some(last) if last.contains(['.', '*', '?']) => {}
        _ => segments.extend(["**".to_owned(), "*".to_owned()]),
    }
    Some(segments)
}

/// The config that each `references` entry names, when it is in the repository.
pub(super) fn referenced_configs(directory: &str, config: &Value) -> Vec<String> {
    config["references"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|reference| reference["path"].as_str())
        .filter_map(|name| {
            let mut segments = repository_segments(directory, &name.replace('\\', "/"))?;
            if !name.ends_with(".json") {
                segments.push("tsconfig.json".to_owned());
            }
            Some(segments.join("/"))
        })
        .collect()
}

/// Patterns as path segments relative to the repository.
pub(super) struct ProjectFiles {
    listed: BTreeSet<String>,
    included: Vec<Vec<String>>,
    excluded: Vec<Vec<String>>,
}

impl ProjectFiles {
    /// The file extension is not considered, as in the worker.
    pub(super) fn contains(&self, path: &str) -> bool {
        if self.listed.contains(path) {
            return true;
        }
        let segments = path.split('/').collect::<Vec<_>>();
        self.included
            .iter()
            .any(|pattern| includes_path(pattern, &segments))
            && !self
                .excluded
                .iter()
                .any(|pattern| excludes_path(pattern, &segments))
    }
}

fn includes_path(pattern: &[String], segments: &[&str]) -> bool {
    let mut positions = with_skipped_globstars(pattern, BTreeSet::from([0]));
    for segment in segments {
        positions = advance(pattern, &positions, |expected| {
            matches_included_segment(expected, segment)
        });
    }
    positions.contains(&pattern.len())
}

/// `exclude` also covers everything below a directory that it matches.
fn excludes_path(pattern: &[String], segments: &[&str]) -> bool {
    let mut positions = with_skipped_globstars(pattern, BTreeSet::from([0]));
    segments.iter().any(|segment| {
        positions = advance(pattern, &positions, |expected| {
            segment_matches(expected, segment)
        });
        positions.contains(&pattern.len())
    })
}

/// The positions in the pattern after one more path segment.
fn advance(
    pattern: &[String],
    positions: &BTreeSet<usize>,
    matches: impl Fn(&str) -> bool,
) -> BTreeSet<usize> {
    let next = positions
        .iter()
        .filter_map(|&position| {
            let expected = pattern.get(position)?;
            let consumed = usize::from(expected != "**");
            matches(expected).then_some(position + consumed)
        })
        .collect();
    with_skipped_globstars(pattern, next)
}

/// Adds the positions after a `**`, which can also match no segment.
fn with_skipped_globstars(pattern: &[String], mut positions: BTreeSet<usize>) -> BTreeSet<usize> {
    for (position, expected) in pattern.iter().enumerate() {
        if expected == "**" && positions.contains(&position) {
            positions.insert(position + 1);
        }
    }
    positions
}

/// A wildcard does not mean hidden files or installed packages.
fn matches_included_segment(pattern: &str, segment: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == segment;
    }
    let is_hidden = IMPLICITLY_EXCLUDED.contains(&segment)
        || (segment.starts_with('.') && pattern.starts_with(['*', '?']));
    !is_hidden && segment_matches(pattern, segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_files_match_the_web_worker() {
        let cases: Value = serde_json::from_str(include_str!(
            "../../../../workers/web/test/fixtures/typescript-project-files.json"
        ))
        .expect("shared cases");
        let cases = cases.as_array().expect("a list of cases");
        assert_eq!(cases.len(), 11);
        for case in cases {
            let mut lists = FileLists::default();
            let mut directory = "";
            for config in case["configs"].as_array().expect("configs") {
                directory = config["directory"].as_str().expect("directory");
                lists = lists.overridden_by(FileLists::read(directory, &config["config"]));
            }
            let files = lists.project_files(directory);
            for (list, expected) in [("contains", true), ("omits", false)] {
                for path in case[list].as_array().expect("paths") {
                    let path = path.as_str().expect("path");
                    assert_eq!(files.contains(path), expected, "{}: {path}", case["name"]);
                }
            }
        }
    }

    #[test]
    fn references_name_a_config_or_the_tsconfig_of_a_directory() {
        let config = serde_json::json!({ "references": [
            { "path": "./tsconfig.app.json" }, { "path": "../lib" }, { "path": "../../outside" }, { "path": 1 }
        ] });
        assert_eq!(
            referenced_configs("app", &config),
            ["app/tsconfig.app.json", "lib/tsconfig.json"]
        );
    }
}
