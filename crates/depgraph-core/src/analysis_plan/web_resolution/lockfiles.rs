//! Names of the published packages that npm, Yarn, and Bun lockfiles hold.

use super::{
    FileKind, MAX_MANIFEST_BYTES, is_within, jsonc, local_version, parent_directory, read_bounded,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// `None` for a file that it cannot parse.
type PackageReader = fn(&[u8]) -> Option<BTreeSet<String>>;

/// Adds `yarn.lock` and `bun.lock` where no lockfile that `locked` holds
/// already decides. A repository can keep an old one of another package manager.
pub(super) fn add_yarn_and_bun(
    root: &Path,
    files: &BTreeMap<String, FileKind>,
    locked: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let mut added = BTreeMap::<String, BTreeSet<String>>::new();
    for path in files.keys() {
        let directory = parent_directory(path);
        let Some(read_packages) = reader(path.rsplit('/').next().unwrap_or(path)) else {
            continue;
        };
        if locked.keys().any(|decided| is_within(directory, decided)) {
            continue;
        }
        let bytes = read_bounded(root, path, MAX_MANIFEST_BYTES).ok();
        // An unreadable lockfile must not hide one in a directory above it.
        if let Some(packages) = bytes.and_then(|bytes| read_packages(&bytes)) {
            added
                .entry(directory.to_owned())
                .or_default()
                .extend(packages);
        }
    }
    locked.extend(added);
}

fn reader(file_name: &str) -> Option<PackageReader> {
    match file_name {
        "yarn.lock" => Some(|bytes| {
            if bytes.trim_ascii_start().starts_with(b"{") {
                return jsonc(bytes).and_then(|lock| yarn_json_packages(&lock));
            }
            let text = String::from_utf8_lossy(bytes);
            is_yarn_lockfile(&text).then(|| yarn_packages(&text))
        }),
        "bun.lock" => Some(|bytes| jsonc(bytes).map(|lock| bun_packages(&lock))),
        _ => None,
    }
}

/// Format 1 nests the packages below the one whose directory holds them. Empty
/// for a later one, which lists them by location in `packages`.
pub(super) fn npm_v1_packages(lock: &Value) -> BTreeSet<String> {
    if lock["packages"].is_object() {
        return BTreeSet::new();
    }
    let mut packages = BTreeSet::new();
    let mut pending = vec![lock];
    while let Some(holder) = pending.pop() {
        for (name, metadata) in holder["dependencies"].as_object().into_iter().flatten() {
            if !metadata["version"].as_str().is_some_and(local_version) {
                packages.insert(name.clone());
            }
            pending.push(metadata);
        }
    }
    packages
}

/// An empty one counts, because it marks the root of a project for Yarn.
fn is_yarn_lockfile(text: &str) -> bool {
    let is_empty = |line: &str| line.trim().is_empty() || line.starts_with('#');
    text.lines().all(is_empty) || text.lines().any(|line| yarn_entry_packages(line).is_some())
}

/// Each entry starts with a line of the descriptors that lead to it, such as
/// `"a@^1.0.0", a@^1.1.0:` from Yarn 1 and `"a@npm:^1.0.0, a@npm:^1.1.0":` later.
fn yarn_packages(text: &str) -> BTreeSet<String> {
    let mut packages = BTreeSet::new();
    let mut entry = Vec::new();
    for line in text.lines() {
        if yarn_installs_directory(line) {
            entry.clear();
        } else if let Some(names) = yarn_entry_packages(line) {
            packages.extend(std::mem::replace(&mut entry, names));
        }
    }
    packages.extend(entry);
    packages
}

/// `None` for a line that starts no entry. Empty for an entry of a local directory.
fn yarn_entry_packages(line: &str) -> Option<Vec<String>> {
    if line.starts_with([' ', '\t', '#']) {
        return None;
    }
    // Yarn 2 and later write a long key as `? "key"`, with the colon on the next line.
    let key = line
        .strip_prefix("? ")
        .or_else(|| line.trim_end().strip_suffix(':'))
        .filter(|key| !key.is_empty())?
        .replace('"', "");
    Some(yarn_key_packages(&key))
}

/// Empty when one of the descriptors names a local directory.
fn yarn_key_packages(key: &str) -> Vec<String> {
    key.split(", ")
        .filter_map(name_and_version)
        .map(|(name, range)| (!yarn_local_range(range)).then(|| name.to_owned()))
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

/// Yarn 6 writes JSON, and leaves the workspace packages out.
fn yarn_json_packages(lock: &Value) -> Option<BTreeSet<String>> {
    lock["__metadata"].as_object()?;
    let entries = lock["entries"].as_object().into_iter().flatten();
    let published = entries.filter(|(_, entry)| {
        entry["resolution"]["resolution"]
            .as_str()
            .and_then(name_and_version)
            .is_some_and(|(_, reference)| !yarn_local_range(reference))
    });
    Some(
        published
            .flat_map(|(key, _)| yarn_key_packages(key))
            .collect(),
    )
}

/// Whether a field of an entry says that a local directory is installed, which
/// the ranges in its key can leave out. Yarn 1 marks a `link:` with an empty `uid`.
fn yarn_installs_directory(line: &str) -> bool {
    line == "  uid \"\""
        || line
            .strip_prefix("  resolution: ")
            .and_then(|locator| name_and_version(locator.trim_matches('"')))
            .is_some_and(|(_, reference)| yarn_local_range(reference))
}

/// A patch quotes what it applies to, such as `patch:a@file%3A./a#./a.patch`,
/// where Yarn 6 quotes the `@` too.
fn yarn_local_range(range: &str) -> bool {
    let quoted = range
        .strip_prefix("patch:")
        .map(|source| source.replace("%40", "@").replace("%3A", ":"));
    let source = quoted
        .as_deref()
        .and_then(name_and_version)
        .map_or(range, |(_, source)| source);
    local_version(source)
}

/// Bun names an entry by its place, such as `owner/name`, and starts it with
/// the `name@version` that it installed there.
fn bun_packages(lock: &Value) -> BTreeSet<String> {
    lock["packages"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, entry)| {
            entry[0]
                .as_str()
                .and_then(name_and_version)
                .is_some_and(|(_, version)| !bun_local_version(version))
        })
        .map(|(place, _)| package_at_end(place).to_owned())
        .collect()
}

/// Bun writes a local archive as a bare path, such as `vendor/a.tgz`.
fn bun_local_version(version: &str) -> bool {
    let is_path =
        version.contains('/') || [".tgz", ".tar.gz"].iter().any(|end| version.ends_with(end));
    local_version(version) || (is_path && !version.contains(':'))
}

/// `@scope/name` or `name` at the end of a path.
fn package_at_end(place: &str) -> &str {
    let mut separators = place.rmatch_indices('/').map(|(at, _)| at + 1);
    let name = separators.next().unwrap_or(0);
    let scope = separators.next().unwrap_or(0);
    if place[scope..].starts_with('@') {
        &place[scope..]
    } else {
        &place[name..]
    }
}

fn name_and_version(descriptor: &str) -> Option<(&str, &str)> {
    let (at, _) = descriptor.match_indices('@').find(|(at, _)| *at > 0)?;
    Some((&descriptor[..at], &descriptor[at + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(packages: BTreeSet<String>) -> Vec<String> {
        packages.into_iter().collect()
    }

    fn read(file_name: &str, text: &str) -> Vec<String> {
        names(reader(file_name).unwrap()(text.as_bytes()).unwrap())
    }

    #[test]
    fn an_npm_v1_lockfile_gives_the_published_packages_at_every_depth() {
        let lock = serde_json::json!({"lockfileVersion": 1, "dependencies": {
            "ms": {"version": "2.1.3", "dependencies": {"@scope/nested": {"version": "1.0.0"}}},
            "local": {"version": "file:packages/local", "dependencies": {"below-local": {"version": "1.0.0"}}}
        }});
        assert_eq!(
            names(npm_v1_packages(&lock)),
            ["@scope/nested", "below-local", "ms"]
        );
        // Format 2 has both.
        let lock =
            serde_json::json!({"packages": {}, "dependencies": {"ms": {"version": "2.1.3"}}});
        assert!(npm_v1_packages(&lock).is_empty());
    }

    #[test]
    fn yarn_lockfiles_of_every_version_give_the_published_packages() {
        let classic = concat!(
            "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n",
            "# yarn lockfile v1\n\n\n",
            "\"@scope/a@^1.0.0\", \"@scope/a@>= 1.0.0 < 2\":\n  version \"1.0.0\"\n  dependencies:\n    below \"^1.0.0\"\n\n",
            "\"alias@npm:real@^1.0.0\":\n  version \"1.0.0\"\n\n",
            "\"local@file:./vendor/local\", local@^1.0.0:\n  version \"1.0.0\"\n\n",
            "ms@^2.1.0:\n  version \"2.1.3\"\n\n",
            // `resolutions` can send a published range to a directory.
            "linked@^1.0.0:\n  version \"0.0.0\"\n  uid \"\"\n\n",
            "\"linked@link:./vendor/linked\":\n  version \"0.0.0\"\n  uid \"\"\n",
        );
        assert_eq!(read("yarn.lock", classic), ["@scope/a", "alias", "ms"]);
        let berry = concat!(
            "# This file is generated by running \"yarn install\" inside your project.\r\n\r\n",
            "__metadata:\r\n  version: 8\r\n\r\n",
            "\"@scope/a@npm:^1.0.0, @scope/a@npm:^1.1.0\":\r\n  version: 1.1.0\r\n  languageName: node\r\n\r\n",
            "\"app@npm:^1.0.0, app@workspace:packages/app\":\r\n  version: 0.0.0-use.local\r\n\r\n",
            "\"linked@portal:./vendor/linked::locator=root%40workspace%3A.\":\r\n  version: 0.0.0-use.local\r\n\r\n",
            "\"ms@patch:ms@npm%3A2.1.3#./ms.patch::locator=root%40workspace%3A.\":\r\n  version: 2.1.3\r\n\r\n",
            "\"patched-local@patch:patched-local@file%3A./vendor/x#./x.patch::locator=root%40workspace%3A.\":\r\n  version: 1.0.0\r\n\r\n",
            "\"resolved-local@npm:^1.0.0\":\r\n  version: 0.0.0-use.local\r\n  resolution: \"resolved-local@portal:./vendor/y::locator=root%40workspace%3A.\"\r\n\r\n",
            "\"z@npm:^1.0.0\":\r\n  version: 1.0.0\r\n  resolution: \"z@npm:1.0.0\"\r\n\r\n",
            "? \"long@npm:^1.0.0, long@npm:^1.1.0\"\r\n:\r\n  version: 1.1.0\r\n",
        );
        assert_eq!(read("yarn.lock", berry), ["@scope/a", "long", "ms", "z"]);
    }

    #[test]
    fn a_yarn_lockfile_in_json_gives_the_published_packages() {
        // From Yarn 6.0.0, with shorter checksums.
        let lock = r##"{
          "__metadata": {"version": 13},
          "entries": {
            "@scope/a@npm:^1.0.0, @scope/a@npm:^1.1.0": {
              "checksum": "6bbb",
              "resolution": {"resolution": "@scope/a@npm:1.1.0", "version": "1.1.0", "dependencies": {"ms": "^2.1.0"}}
            },
            "archive@file:scripts/archive.tgz::parent=root@workspace:root": {
              "checksum": "5ac1",
              "resolution": {"resolution": "archive@file:scripts/archive.tgz#5ac1::parent=root@workspace:root", "version": "0.0.0"}
            },
            "resolve@patch:resolve%40npm%3A%5E1.20.0#<builtin>": {
              "checksum": null,
              "resolution": {"resolution": "resolve@patch:resolve%40npm%3A1.22.11#<builtin>&checksum=85ea", "version": "1.22.11"}
            },
            "patched-local@patch:patched-local%40file%3A./vendor/x#./x.patch": {
              "checksum": null,
              "resolution": {"resolution": "patched-local@patch:patched-local%40file%3A./vendor/x#./x.patch", "version": "1.0.0"}
            }
          }
        }"##;
        assert_eq!(read("yarn.lock", lock), ["@scope/a", "resolve"]);
        assert_eq!(
            read("yarn.lock", r#"{"__metadata": {"version": 13}}"#),
            [""; 0]
        );
        for broken in ["{", "{}"] {
            assert_eq!(reader("yarn.lock").unwrap()(broken.as_bytes()), None);
        }
    }

    #[test]
    fn an_empty_yarn_lockfile_is_not_a_broken_one() {
        let packages = |text: &str| reader("yarn.lock").unwrap()(text.as_bytes());
        for empty in [
            "",
            "# yarn lockfile v1\n\n\n",
            "__metadata:\n  version: 8\n",
        ] {
            assert_eq!(packages(empty), Some(BTreeSet::new()), "{empty:?}");
        }
        assert_eq!(packages("not a lockfile"), None);
    }

    #[test]
    fn a_bun_lockfile_gives_the_published_packages() {
        let lock = r#"{
          "lockfileVersion": 1,
          "workspaces": { "": { "name": "root", "dependencies": { "ms": "^2.1.0", }, }, },
          "packages": {
            "@fx/app": ["@fx/app@workspace:packages/app"],
            "alias": ["real@1.0.0", "", {}, "sha512-x"],
            "ms": ["ms@2.1.3", "", {}, "sha512-x"],
            "ms/@scope/nested": ["@scope/nested@1.0.0", "", {}, "sha512-x"],
            "@fx/app/below": ["below@1.0.0", "", {}, "sha512-x"],
            "linked": ["linked@link:linked", {}],
            "archive": ["archive@vendor/archive.tgz", {}],
            "root-archive": ["root-archive@root-archive.tar.gz", {}],
            "remote": ["remote@github:owner/remote#0123456", {}, "owner-remote-0123456"],
            "folder": ["folder@file:vendor/folder", {}],
          },
        }"#;
        assert_eq!(
            read("bun.lock", lock),
            ["@scope/nested", "alias", "below", "ms", "remote"]
        );
        assert_eq!(reader("bun.lock").unwrap()(b"not a lockfile"), None);
    }
}
