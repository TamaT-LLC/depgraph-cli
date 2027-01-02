//! Dependency names of a Python manifest, read by the same rules as
//! `manifest` in `workers/python/depgraph_python_worker.py`, so a manifest the
//! worker has just scanned declares exactly the names in the graph.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use depgraph_store::{NodeRecord, is_python_manifest_node};
pub(crate) use depgraph_store::{is_python_manifest, is_requirements_file};

use super::dependency::string_property;

/// The path of a manifest that the Python worker recorded, with or without declarations.
pub(crate) fn scanned_manifest_path(node: &NodeRecord) -> Option<&str> {
    let property = |key: &str| string_property(node, key).map(Cow::Borrowed);
    is_python_manifest_node(&node.kind, property)
        .then(|| string_property(node, "path"))
        .flatten()
}

/// Distribution names compare case-insensitively with runs of `.`, `-`, and
/// `_` treated as one `-`.
pub(crate) fn normalize_distribution_name(name: &str) -> String {
    let mut normalized = String::with_capacity(name.len());
    for character in name.chars().flat_map(char::to_lowercase) {
        if !matches!(character, '.' | '_' | '-') {
            normalized.push(character);
        } else if !normalized.ends_with('-') {
            normalized.push('-');
        }
    }
    normalized
}

/// Normalized names of the declared dependencies, or `None` when the worker
/// would reject the manifest.
pub(crate) fn parse_declared_dependencies(path: &str, text: &str) -> Option<BTreeSet<String>> {
    // The worker drops a byte order mark and normalizes line ends on reading.
    let text = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let requirements = match path.rsplit('/').next() {
        Some("pyproject.toml") => pyproject_requirements(&text)?,
        Some("setup.cfg") => setup_cfg_requirements(&text),
        _ => requirements_lines(&text),
    };
    Some(
        requirements
            .iter()
            .filter_map(|requirement| distribution_name(requirement))
            .map(normalize_distribution_name)
            .collect(),
    )
}

/// The lines of a requirements file, joined as pip does where one ends with `\`. A
/// comment ends the line that it continues.
fn requirements_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with('#') {
            lines.push(std::mem::take(&mut joined));
        } else if line.ends_with('\\') {
            joined.push_str(line.trim_matches('\\'));
        } else {
            lines.push(std::mem::take(&mut joined) + line);
        }
    }
    lines.push(joined);
    for line in &mut lines {
        // Options of a requirement, such as `--hash`, follow its name.
        if let Some(end) = [" --", "\t--", " -C", "\t-C"]
            .iter()
            .filter_map(|option| line.find(option))
            .min()
        {
            line.truncate(end);
        }
    }
    lines
}

fn pyproject_requirements(text: &str) -> Option<Vec<String>> {
    let value = toml::from_str::<toml::Value>(text).ok()?;
    let mut requirements = Vec::new();
    if let Some(dependencies) = value
        .get("project")
        .and_then(|project| project.get("dependencies"))
    {
        for dependency in dependencies.as_array()? {
            requirements.push(dependency.as_str()?.to_owned());
        }
    }
    if let Some(dependencies) = value
        .get("tool")
        .and_then(|tool| tool.get("poetry"))
        .and_then(|poetry| poetry.get("dependencies"))
    {
        requirements.extend(
            dependencies
                .as_table()?
                .keys()
                .filter(|name| !name.eq_ignore_ascii_case("python"))
                .cloned(),
        );
    }
    Some(requirements)
}

/// `install_requires` of `[options]`, or of `[DEFAULT]` when `[options]` does not set
/// it: the value on its own line and every line that continues it by being indented
/// deeper than the option.
fn setup_cfg_requirements(text: &str) -> Vec<String> {
    // Empty while a section does not set the option, which has at least one line.
    let mut requirements = BTreeMap::<&str, Vec<String>>::new();
    let mut section = "";
    let mut in_value = false;
    let mut option_indent = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let requirement = if option_indent.is_some_and(|option| indent > option) {
            trimmed
        } else if let Some(header) = trimmed.strip_prefix('[') {
            section = header.split(']').next().unwrap_or(header);
            requirements.entry(section).or_default();
            option_indent = None;
            continue;
        } else {
            option_indent = Some(indent);
            let (key, value) = trimmed.split_once(['=', ':']).unwrap_or((trimmed, ""));
            in_value = key.trim().eq_ignore_ascii_case("install_requires");
            value
        };
        if in_value {
            let lines = requirements.entry(section).or_default();
            lines.push(requirement.to_owned());
        }
    }
    let requirements = match requirements.remove("options") {
        Some(own) if own.is_empty() => requirements.remove("DEFAULT").unwrap_or_default(),
        own => own.unwrap_or_default(),
    };
    // Setuptools separates a list on a single line with semicolons.
    match requirements.as_slice() {
        [line] => line.split(';').map(str::to_owned).collect(),
        _ => requirements,
    }
}

/// The name at the start of a requirement, or `None` for comments, options,
/// URLs, and anything else that does not start with a distribution name.
fn distribution_name(requirement: &str) -> Option<&str> {
    let requirement = requirement.trim();
    let end = requirement
        .find(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
        })
        .unwrap_or(requirement.len());
    let (name, rest) = requirement.split_at(end);
    let is_separated = rest
        .chars()
        .next()
        .is_none_or(|next| " \t[(@=<>!~;".contains(next))
        && rest
            .trim_start()
            .chars()
            .next()
            .is_none_or(|next| "[(@=<>!~;#".contains(next));
    let is_edge = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_alphanumeric);
    (is_separated && is_edge(name.as_bytes().first()) && is_edge(name.as_bytes().last()))
        .then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(path: &str, text: &str) -> Vec<String> {
        parse_declared_dependencies(path, text)
            .expect("valid manifest")
            .into_iter()
            .collect()
    }

    #[test]
    fn issue_829_pyproject_reads_project_and_poetry_dependencies() {
        assert_eq!(
            declared(
                "api/pyproject.toml",
                r#"
[project]
dependencies = ["Alpha_Lib[extra]>=1 ; python_version > '3'", "beta.lib @ https://example.test/b.whl"]
[project.optional-dependencies]
extra = ["not-read"]
[tool.poetry.dependencies]
python = "^3.11"
gamma = "1"
"#
            ),
            ["alpha-lib", "beta-lib", "gamma"]
        );
        assert!(declared("pyproject.toml", "[build-system]\n").is_empty());
        for invalid in [
            "[project\n",
            "[project]\ndependencies = 'a'\n",
            "[project]\ndependencies = [1]\n",
        ] {
            assert!(parse_declared_dependencies("pyproject.toml", invalid).is_none());
        }
    }

    #[test]
    fn issue_829_setup_cfg_reads_only_install_requires_of_options() {
        assert_eq!(
            declared(
                "setup.cfg",
                "[metadata]\ninstall_requires = wrong\n[options]\nInstall_Requires = inline\n    alpha>=1\n    # comment\n\n    beta\npackages = find:\n    not-a-dependency\n[options.extras_require]\ndev =\n    extra\n"
            ),
            ["alpha", "beta", "inline"]
        );
        assert_eq!(
            declared(
                "setup.cfg",
                "[options]\n  packages = find:\n  install_requires =\n    alpha\n  zip_safe = no\n"
            ),
            ["alpha"]
        );
        for (options, expected) in [
            ("[options]\npackages = find:\n", vec!["inherited"]),
            ("[options]\n", vec!["inherited"]),
            ("[options]\ninstall_requires =\n", vec![]),
            ("[options]\ninstall_requires = own\n", vec!["own"]),
            (
                "[options]\ninstall_requires = own>=1; other\n",
                vec!["other", "own"],
            ),
            (
                "[options]\ninstall_requires =\n    own; python_version > '3'\n",
                vec!["own"],
            ),
            ("[options.extras_require]\n", vec![]),
        ] {
            let text = format!("[DEFAULT]\ninstall_requires =\n    inherited\n{options}");
            assert_eq!(declared("setup.cfg", &text), expected, "{options}");
        }
    }

    #[test]
    fn issue_829_requirements_skip_lines_without_a_distribution_name() {
        assert_eq!(
            declared(
                "requirements-dev.txt",
                "# comment\n-r base.txt\n--hash=sha256:0\nhttps://example.test/a.whl\n./local\nalpha==1  # note\nBeta__Lib\ntrailing-\n\n"
            ),
            ["alpha", "beta-lib"]
        );
    }

    #[test]
    fn issue_824_requirements_join_continued_lines() {
        assert_eq!(
            declared(
                "requirements/base.txt",
                "alpha==1 \\\n    --hash=sha256:0 \\\n    --hash=sha256:1\nbe\\\nta\ngamma \\\n  # ends here \\\ndelta\nsome words\nepsilon # a \\\nnot-read\nlast --hash=sha256:2\\"
            ),
            ["alpha", "beta", "delta", "epsilon", "gamma", "last"]
        );
    }

    #[test]
    fn issue_829_manifests_may_start_with_a_byte_order_mark_and_use_any_line_end() {
        for (path, text) in [
            ("requirements.txt", "\u{feff}alpha==1\r\nbeta\rgamma\r\n"),
            (
                "setup.cfg",
                "\u{feff}[options]\r\ninstall_requires =\r\n  alpha\r\n  beta\r  gamma\r\n",
            ),
            (
                "pyproject.toml",
                "\u{feff}[project]\r\ndependencies = [\"alpha\",\r\n  \"beta\",\r\"gamma\"]\r\n",
            ),
        ] {
            assert_eq!(declared(path, text), ["alpha", "beta", "gamma"], "{path}");
        }
    }

    #[test]
    fn issue_829_manifest_names_match_the_worker_inventory() {
        for path in [
            "pyproject.toml",
            "api/setup.cfg",
            "requirements/x/requirements-dev.txt",
            "requirements/dev.txt",
        ] {
            assert!(is_python_manifest(path), "{path}");
        }
        for path in [
            "requirements/constraints.txt",
            "setup.py",
            "package.json",
            "Cargo.toml",
        ] {
            assert!(!is_python_manifest(path), "{path}");
        }
    }
}
