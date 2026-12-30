//! What the result of the Rust worker depends on.
//!
//! The Rust worker analyzes the repository as one unit, but reads only a part
//! of it. The key of its checkpoint therefore leaves out the content of files
//! that it never opens.

use std::{
    collections::{BTreeSet, HashMap},
    fs, io,
    path::{Component, Path, PathBuf},
};

use depgraph_protocol::{parallel, read_bounded_repository_file};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    analysis_plan::{
        REPOSITORY_ROOT, WEB_SOURCE_SUFFIXES, file_name, has_suffix, join_relative,
        parent_directory,
    },
    cache::{
        PreflightFileWitness, PreflightInventorySnapshot, capture_input_witness,
        update_entry_digest,
    },
    config::CONFIG_FILE,
    worker::WorkerEvents,
};

const DIGEST_PREFIX: &str = "rust-unit-inputs-v1:";

/// Whether [`rust_input_digest`] made this digest.
pub(crate) fn is_rust_input_digest(digest: &str) -> bool {
    digest.starts_with(DIGEST_PREFIX)
}

/// The digest of the repository as it is now, or as `known` shows it.
pub(crate) fn current_rust_input_digest(
    root: &Path,
    store_path: Option<&Path>,
    known: Option<&PreflightInventorySnapshot>,
) -> Option<String> {
    match known {
        Some(inventory) => rust_input_digest(root, inventory),
        None => rust_input_digest(root, &capture_input_witness(root, store_path)?),
    }
}

/// Digest of what the Rust worker reads of the repository, or `None` when that
/// is hard to tell, because of a symlink or a file that cannot be read.
///
/// The worker opens Rust sources, Cargo manifests and lockfiles, and toolchain
/// and Cargo configuration. Of any other file it asks at most whether it
/// exists, for `include_str!` and the like. The content of the sources of
/// other languages, Markdown included, is therefore left out. Every other file
/// counts, also those that the worker does not open today. The repository
/// configuration belongs to the execution digest.
fn rust_input_digest(root: &Path, inventory: &PreflightInventorySnapshot) -> Option<String> {
    if inventory.has_symlinks {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut add = |kind: &str, path: &str, content: Option<&[u8; 32]>| {
        update_entry_digest(&mut hasher, kind, path.as_bytes());
        hasher.update(content.map_or(&[][..], |hash| hash));
    };
    let mut package_directories = BTreeSet::from([REPOSITORY_ROOT]);
    for path in &inventory.non_store_paths {
        match file_name(path) {
            CONFIG_FILE => continue,
            "Cargo.toml" => {
                package_directories.insert(parent_directory(path));
            }
            _ => {}
        }
        if has_content_foreign_to_rust(path) {
            add("path", path, None);
        } else {
            add("content", path, Some(&inventory.files.get(path)?.sha256));
        }
    }
    let canonical_root = root.canonicalize().ok()?;
    for directory in package_directories {
        for found in files_that_cargo_finds(&canonical_root, directory, &inventory.files)? {
            add(found.kind, &found.path, found.content.as_ref());
        }
    }
    Some(format!("{DIGEST_PREFIX}{:x}", hasher.finalize()))
}

fn has_content_foreign_to_rust(path: &str) -> bool {
    has_suffix(path, &[".go", ".py", ".pyi"]) || has_suffix(path, &WEB_SOURCE_SUFFIXES)
}

/// A longer file is not read to tell what the worker finds.
const MAX_READ_BYTES: usize = 16 * 1024 * 1024;

/// The files with this name count by their content.
const READ_BY_WORKER: [&str; 3] = ["Cargo.lock", "rust-toolchain", "rust-toolchain.toml"];

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct FoundFile {
    path: String,
    kind: &'static str,
    /// The hash of the content, if the worker reads it.
    content: Option<[u8; 32]>,
}

/// What the worker looks for on disk in the directory of a package and the
/// inventory lacks, since Git ignores it. The rules are those of the worker's
/// Cargo mirror and manifest reader, except that the answer is `None` where the
/// worker may give up: at a symlink, or at what cannot be read.
fn files_that_cargo_finds(
    canonical_root: &Path,
    directory: &str,
    inventory: &HashMap<String, PreflightFileWitness>,
) -> Option<BTreeSet<FoundFile>> {
    const TARGET_DIRECTORIES: [&str; 5] = ["src", "src/bin", "examples", "tests", "benches"];
    let read = |path: &Path| read_bounded_repository_file(canonical_root, path, MAX_READ_BYTES);
    // The worker reads no manifest that Git ignores.
    let manifest = join_relative(directory, "Cargo.toml")
        .filter(|path| inventory.contains_key(path))
        .map_or(Ok(Vec::new()), |path| read(Path::new(&path)))
        .ok()?;
    let manifest = (std::str::from_utf8(&manifest).ok())
        .and_then(|manifest| manifest.parse::<toml::Table>().ok())
        .unwrap_or_default();
    // Any text in the manifest may be the path of a target or a package.
    let texts = strings_in(&toml::Value::Table(manifest));
    // Windows has many ways to write an absolute path in the root.
    let may_be_absolute = |text: &String| {
        text.contains('\\') || text.starts_with("//") || text.get(1..2) == Some(":")
    };
    if cfg!(windows) && texts.iter().any(may_be_absolute) {
        return None;
    }
    let directory = normalized(Path::new(directory));
    let package = canonical_root.join(&directory);
    let in_directories = TARGET_DIRECTORIES
        .into_iter()
        .map(|directory| entries_that_may_be_targets(&package.join(directory)))
        .collect::<Option<Vec<_>>>()?;
    let files = (texts.into_iter().map(PathBuf::from))
        .chain(READ_BY_WORKER.map(PathBuf::from))
        .chain(["build.rs", ".cargo-checksum.json"].map(PathBuf::from));
    let files_or_directories = (TARGET_DIRECTORIES.map(PathBuf::from).into_iter())
        .chain(in_directories.into_iter().flatten());
    let candidates = (files.map(|path| (path, true)))
        .chain(files_or_directories.map(|path| (path, false)))
        .map(|(path, is_for_file)| (normalized(&package.join(path)), is_for_file));

    let mut found = BTreeSet::new();
    for (path, is_for_file) in candidates {
        let Ok(path) = path.strip_prefix(canonical_root) else {
            continue;
        };
        let name = slash_separated(path.to_str()?);
        if inventory.contains_key(&name) {
            continue;
        }
        let known = if path.starts_with(&directory) {
            directory.as_path()
        } else {
            Path::new("")
        };
        let Some(file_type) = file_type_without_symlinks(canonical_root, known, path)? else {
            continue;
        };
        // The worker reports a directory where a file belongs. Whether any other
        // directory exists changes nothing without files in it.
        if file_type.is_dir() && !is_for_file && !name.ends_with(".rs") {
            continue;
        }
        let is_read = file_type.is_file() && READ_BY_WORKER.contains(&file_name(&name));
        let content = if is_read {
            Some(Sha256::digest(read(path).ok()?).into())
        } else {
            None
        };
        found.insert(FoundFile {
            path: name,
            kind: if file_type.is_file() { "file" } else { "other" },
            content,
        });
    }
    Some(found)
}

/// The Rust sources in `directory`, and the `main.rs` of each directory in it.
/// `None` when that cannot be read.
fn entries_that_may_be_targets(directory: &Path) -> Option<Vec<PathBuf>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if is_absent(&error) => return Some(Vec::new()),
        Err(_) => return None,
    };
    entries
        .map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            let is_file = entry.file_type().ok()?.is_file();
            Some(if !is_file {
                vec![path.join("main.rs"), path]
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                vec![path]
            } else {
                Vec::new()
            })
        })
        .collect::<Option<Vec<_>>>()
        .map(|paths| paths.concat())
}

fn is_absent(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn strings_in(value: &toml::Value) -> Vec<String> {
    match value {
        toml::Value::String(text) => vec![text.clone()],
        toml::Value::Array(values) => values.iter().flat_map(strings_in).collect(),
        toml::Value::Table(table) => table.values().flat_map(strings_in).collect(),
        _ => Vec::new(),
    }
}

fn slash_separated(path: &str) -> String {
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    }
}

/// The path without `.` and `..`, by its text alone.
fn normalized(path: &Path) -> PathBuf {
    path.components()
        .fold(PathBuf::new(), |mut path, component| {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    path.pop();
                }
                component => path.push(component),
            }
            path
        })
}

/// What is at `path`, if anything is. `None` when a symlink or an unreadable
/// directory is on the way there from `known`, a directory that is above it.
fn file_type_without_symlinks(
    root: &Path,
    known: &Path,
    path: &Path,
) -> Option<Option<fs::FileType>> {
    let mut on_disk = root.join(known);
    let mut found = None;
    for component in path.strip_prefix(known).unwrap_or(path) {
        on_disk.push(component);
        found = match fs::symlink_metadata(&on_disk) {
            Ok(metadata) if metadata.is_symlink() => return None,
            Ok(metadata) => Some(metadata.file_type()),
            Err(error) if is_absent(&error) => return Some(None),
            Err(_) => return None,
        };
    }
    Some(found)
}

/// The target of an `include!`, `include_str!` or `include_bytes!`. The key of
/// a Rust unit covers the files of the inventory, but a target can be a file
/// that Git ignores.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IncludeTarget {
    source: Option<String>,
    specifier: Option<String>,
    is_resolved: bool,
}

impl IncludeTarget {
    fn from_site(site: &Value) -> Option<Self> {
        let is_include = ["include", "include_str", "include_bytes"]
            .iter()
            .any(|kind| site["kind"] == *kind);
        is_include.then(|| Self {
            source: site["evidence"][0]["path"].as_str().map(str::to_owned),
            specifier: site["specifier"].as_str().map(str::to_owned),
            is_resolved: site["resolution_status"] == "resolved",
        })
    }

    fn exists(&self, canonical_root: &Path) -> bool {
        self.source
            .as_deref()
            .zip(self.specifier.as_deref())
            .and_then(|(source, target)| {
                join_relative(parent_directory(source), &slash_separated(target))
            })
            .and_then(|target| canonical_root.join(target).canonicalize().ok())
            .is_some_and(|target| target.starts_with(canonical_root) && target.is_file())
    }
}

/// The include targets that a Rust unit reported.
pub(crate) fn include_targets(events: &WorkerEvents) -> Vec<IncludeTarget> {
    parallel::map_ahead(
        events.as_encoded(),
        || (),
        |(), event| {
            // Few sites are includes, so most are told apart without parsing them.
            (event.name() == Some("dependency_site") && event.as_json().contains("\"include"))
                .then(|| event.value().ok())
                .flatten()
                .and_then(|event| IncludeTarget::from_site(&event["site"]))
        },
        |found| found.flatten().collect(),
    )
}

/// Whether the includes of an earlier result still find the files that they
/// found, and miss the others.
pub(crate) fn includes_are_unchanged(root: &Path, targets: &[IncludeTarget]) -> bool {
    targets.is_empty()
        || root.canonicalize().is_ok_and(|root| {
            targets
                .iter()
                .all(|target| target.exists(&root) == target.is_resolved)
        })
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result};
    use serde_json::json;

    use super::*;

    #[test]
    fn rust_inputs_ignore_only_the_content_that_the_worker_never_reads() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let digest = || {
            capture_input_witness(root, None)
                .and_then(|inventory| rust_input_digest(root, &inventory))
        };
        for (path, content) in [
            ("Cargo.toml", "[package]\nname = \"fixture\"\n"),
            (".depgraph.toml", "schema_version = 1\n"),
            (
                "src/lib.rs",
                "pub const PAGE: &str = include_str!(\"../web/page.ts\");\n",
            ),
            ("web/page.ts", "export const page = 1;\n"),
            ("vite.config.ts", "export default {};\n"),
            ("tool.go", "package tool\n"),
            ("tool.py", "tool = 1\n"),
            ("README.md", "# Fixture\n"),
            ("target.json", "{}\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a file in the fixture"))?;
            std::fs::write(path, content)?;
        }
        let initial = digest();
        assert!(initial.is_some());
        for path in [
            "web/page.ts",
            "vite.config.ts",
            "tool.go",
            "tool.py",
            "README.md",
            ".depgraph.toml",
        ] {
            std::fs::write(root.join(path), "# changed\n")?;
            assert_eq!(digest(), initial, "{path}");
        }
        for path in ["src/lib.rs", "Cargo.toml", "target.json"] {
            let content = std::fs::read(root.join(path))?;
            std::fs::write(root.join(path), "# changed\n")?;
            assert_ne!(digest(), initial, "{path}");
            std::fs::write(root.join(path), content)?;
            assert_eq!(digest(), initial, "{path}");
        }
        // `include_str!` asks whether the file exists.
        std::fs::remove_file(root.join("web/page.ts"))?;
        assert_ne!(digest(), initial);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../src/lib.rs", root.join("web/link.rs"))?;
            assert_eq!(digest(), None);
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn rust_inputs_count_what_cargo_finds_although_git_ignores_it() -> Result<()> {
        use std::os::unix::fs::symlink;

        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        for directory in ["src/bin/tool", "tests", "gen"] {
            fs::create_dir_all(root.join(directory))?;
        }
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\n[[bin]]\nname = \"made\"\npath = \"gen/made.rs\"\n",
        )?;
        fs::write(root.join("src/lib.rs"), "")?;
        let inventory = capture_input_witness(root, None).expect("an inventory");
        let digest = || rust_input_digest(root, &inventory);
        let initial = digest();
        for ignored in [
            "Cargo.lock",
            ".cargo-checksum.json",
            "build.rs",
            "gen/made.rs",
            "src/bin/tool/main.rs",
            "rust-toolchain",
            "src/main.rs",
            "tests/ignored.rs",
        ] {
            fs::write(root.join(ignored), "")?;
            assert_ne!(digest(), initial, "{ignored}");
            fs::remove_file(root.join(ignored))?;
            assert_eq!(digest(), initial, "{ignored}");
        }
        for unused in ["gen/other.rs", "src/.lib.rs.swp"] {
            fs::write(root.join(unused), "")?;
            assert_eq!(digest(), initial, "{unused}");
        }
        fs::create_dir(root.join("tests/__pycache__"))?;
        assert_eq!(digest(), initial);
        fs::remove_dir(root.join("tests/__pycache__"))?;
        // The worker reports a directory where a file belongs.
        for directory in [
            "Cargo.lock",
            "build.rs",
            "gen/made.rs",
            "rust-toolchain",
            "rust-toolchain.toml",
            "src/main.rs",
            "src/bin/tool/main.rs",
        ] {
            fs::create_dir(root.join(directory))?;
            assert_ne!(digest(), initial, "{directory}");
            fs::remove_dir(root.join(directory))?;
            assert_eq!(digest(), initial, "{directory}");
        }
        fs::write(root.join("Cargo.lock"), "version = 3\n")?;
        let locked = digest();
        fs::write(root.join("Cargo.lock"), "version = 4\n")?;
        assert_ne!(digest(), locked);
        symlink("../gen", root.join("tests/data"))?;
        assert_eq!(digest(), None);
        fs::remove_file(root.join("tests/data"))?;
        assert!(digest().is_some());
        // The worker rejects such a directory, whatever is in it.
        fs::remove_dir(root.join("tests"))?;
        symlink("gone", root.join("tests"))?;
        assert_eq!(digest(), None);
        fs::remove_file(root.join("tests"))?;
        // Every way to write the path of a target counts.
        let canonical_root = root.canonicalize()?;
        let name = canonical_root.file_name().expect("a name").display();
        for path in [
            "gen/m\\u0061de.rs".to_owned(),
            format!("../{name}/gen/made.rs"),
            format!("{}/src/../gen/made.rs", canonical_root.display()),
        ] {
            fs::write(root.join("Cargo.toml"), format!("lib.path = \"{path}\"\n"))?;
            let missing = digest();
            fs::write(root.join("gen/made.rs"), "")?;
            assert_ne!(digest(), missing, "{path}");
            fs::remove_file(root.join("gen/made.rs"))?;
        }
        // The worker rejects the manifest although nothing is behind the link.
        fs::remove_file(root.join("gen/other.rs"))?;
        fs::remove_dir(root.join("gen"))?;
        assert!(digest().is_some());
        symlink("gone", root.join("gen"))?;
        assert_eq!(digest(), None);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn a_manifest_that_git_ignores_is_not_opened() -> Result<()> {
        use std::os::unix::fs::symlink;

        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("repository");
        fs::create_dir_all(root.join("crates/child/src"))?;
        fs::create_dir(root.join("gen"))?;
        fs::write(
            root.join("crates/child/Cargo.toml"),
            "[package]\nname = \"child\"\n",
        )?;
        fs::write(root.join("crates/child/src/lib.rs"), "")?;
        let inventory = capture_input_witness(&root, None).context("an inventory")?;
        let initial = rust_input_digest(&root, &inventory);
        assert!(initial.is_some());
        // The manifest outside names a file that would count.
        let outside = fixture.path().join("Cargo.toml");
        fs::write(&outside, "lib.path = \"gen/made.rs\"\n")?;
        fs::write(root.join("gen/made.rs"), "")?;
        symlink(&outside, root.join("Cargo.toml"))?;
        assert_eq!(rust_input_digest(&root, &inventory), initial);
        Ok(())
    }

    #[test]
    fn a_result_counts_while_includes_find_the_same_files() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let site = |kind: &str, specifier: &str, status: &str| -> Value {
            json!({"event": "dependency_site", "site": {
                "kind": kind,
                "specifier": specifier,
                "resolution_status": status,
                "evidence": [{"path": "src/lib.rs"}],
            }})
        };
        let is_unchanged = |site: Value| {
            includes_are_unchanged(root, &include_targets(&WorkerEvents::from_iter([site])))
        };
        let page = "../dist/page.html";
        assert!(is_unchanged(site("include_str", page, "unresolved")));
        assert!(!is_unchanged(site("include_str", page, "resolved")));
        fs::create_dir(root.join("dist"))?;
        fs::write(root.join("dist/page.html"), "")?;
        assert!(!is_unchanged(site("include_str", page, "unresolved")));
        for kind in ["include", "include_str", "include_bytes"] {
            assert!(is_unchanged(site(kind, page, "resolved")), "{kind}");
        }
        // A target outside the root is never found.
        let outside = "../../outside.txt";
        assert!(is_unchanged(site("include_bytes", outside, "unresolved")));
        assert!(is_unchanged(site(
            "macro_expansion",
            "include_all!",
            "unresolved"
        )));
        Ok(())
    }
}
