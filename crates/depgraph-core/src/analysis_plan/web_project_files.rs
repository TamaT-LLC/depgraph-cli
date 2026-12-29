//! Which files a TypeScript project contains, by `files`, `include` and `exclude`.
//!
//! `typescript-project-files.ts` in the Web worker applies the same rules, and
//! both run the cases of `typescript-project-files.json`.

use super::{REPOSITORY_ROOT, glob_segments, join_relative, segment_matches};
use serde_json::Value;
use std::collections::BTreeSet;

const CONFIG_DIRECTORY_VARIABLE: &str = "${configDir}";
/// Directories that a wildcard in `include` never enters.
const IMPLICITLY_EXCLUDED: [&str; 3] = ["node_modules", "bower_components", "jspm_packages"];

/// The options that decide the files of a project, each inherited on its own.
#[derive(Clone, Default)]
pub(super) struct FileLists {
    files: Option<Vec<PathPattern>>,
    include: Option<Vec<PathPattern>>,
    exclude: Option<Vec<PathPattern>>,
    out_dir: Option<PathPattern>,
    declaration_dir: Option<PathPattern>,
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
        let path_pattern = |pattern: &str| PathPattern {
            directory: directory.to_owned(),
            pattern: pattern.replace('\\', "/"),
        };
        let declared = |option: &str| {
            let patterns = config[option].as_array()?.iter().filter_map(Value::as_str);
            Some(patterns.map(path_pattern).collect())
        };
        let output_directory =
            |option: &str| config["compilerOptions"][option].as_str().map(path_pattern);
        Self {
            files: declared("files"),
            include: declared("include"),
            exclude: declared("exclude"),
            out_dir: output_directory("outDir"),
            declaration_dir: output_directory("declarationDir"),
        }
    }

    /// Lets the lists of a later config in the chain replace the earlier ones.
    pub(super) fn overridden_by(self, later: Self) -> Self {
        Self {
            files: later.files.or(self.files),
            include: later.include.or(self.include),
            exclude: later.exclude.or(self.exclude),
            out_dir: later.out_dir.or(self.out_dir),
            declaration_dir: later.declaration_dir.or(self.declaration_dir),
        }
    }

    /// The files of the project whose own config is in `config_directory`.
    pub(super) fn project_files(&self, config_directory: &str) -> ProjectFiles {
        let resolve = |patterns: &[PathPattern]| {
            patterns
                .iter()
                .filter_map(|pattern| pattern.segments(config_directory))
                .collect::<Vec<_>>()
        };
        let include = if self.include.is_none() && self.files.is_none() {
            Vec::from_iter(repository_segments(config_directory, "**/*"))
        } else {
            resolve(self.include.as_deref().unwrap_or_default())
        };
        ProjectFiles {
            listed: resolve(self.files.as_deref().unwrap_or_default())
                .iter()
                .map(|segments| segments.join("/"))
                .collect(),
            included: include.into_iter().filter_map(include_pattern).collect(),
            excluded: match &self.exclude {
                Some(exclude) => resolve(exclude),
                // Then TypeScript leaves out the directories that the project writes to.
                None => [&self.out_dir, &self.declaration_dir]
                    .into_iter()
                    .flatten()
                    .filter_map(|directory| directory.segments(config_directory))
                    .collect(),
            },
        }
    }
}

impl PathPattern {
    /// `None` for a path outside the repository, which matches no file of it.
    fn segments(&self, config_directory: &str) -> Option<Vec<String>> {
        declared_path(config_directory, &self.directory, &self.pattern)
            .map(|path| path_segments(&path))
    }
}

/// The repository path that the config in `directory` declares. `${configDir}`
/// means the directory of the config that inherits it.
pub(super) fn declared_path(config_directory: &str, directory: &str, path: &str) -> Option<String> {
    match path.strip_prefix(CONFIG_DIRECTORY_VARIABLE) {
        Some(rest) => join_relative(config_directory, rest.trim_start_matches('/')),
        None => join_relative(directory, path),
    }
}

fn repository_segments(directory: &str, path: &str) -> Option<Vec<String>> {
    join_relative(directory, path).map(|path| path_segments(&path))
}

fn path_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|segment| *segment != REPOSITORY_ROOT)
        .map(str::to_owned)
        .collect()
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
    // Most files are far from most of the projects that a config references.
    let is_reachable = pattern
        .iter()
        .take_while(|segment| !segment.contains(['*', '?']))
        .zip(segments)
        .all(|(expected, segment)| expected == segment);
    if !is_reachable {
        return false;
    }
    let pattern = pattern.iter().map(String::as_str);
    glob_segments(pattern, segments, matches_included_segment)[segments.len()]
}

/// `exclude` also covers everything below a directory that it matches.
fn excludes_path(pattern: &[String], segments: &[&str]) -> bool {
    let pattern = pattern.iter().map(String::as_str);
    glob_segments(pattern, segments, segment_matches)[1..].contains(&true)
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
        assert_eq!(cases.len(), 13);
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
