//! Content witness for the confined installed declaration context used by Web analysis.
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 250_000;
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Includes negative lookup boundaries, symlink identities, manifests and declaration bytes.
/// Runtime JS is never evaluated or read. All visited targets remain under `root`.
pub(crate) fn fingerprint(
    root: &Path,
    inventory: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<String> {
    let root = root.canonicalize()?;
    let mut roots = BTreeSet::new();
    for relative in inventory {
        if !is_web_input(relative.as_ref()) {
            continue;
        }
        let mut directory = root.join(relative.as_ref());
        while directory.pop() && directory.starts_with(&root) {
            roots.insert(directory.join("node_modules"));
            if roots.len() > MAX_ENTRIES {
                bail!("external declaration lookup boundary limit exceeded");
            }
        }
    }
    let mut witness = Witness {
        root: &root,
        digest: Sha256::new(),
        visited: BTreeSet::new(),
        entries: 0,
        bytes: 0,
    };
    witness.digest.update(b"depgraph-web-declarations-v1\0");
    for directory in roots {
        witness.visit(&directory, 0)?;
    }
    Ok(format!("{:x}", witness.digest.finalize()))
}

/// Digest of the paths a Web worker run probed through `node_modules`, as
/// they are now: absence, symlink target, location within `root` and the
/// bytes of a regular file.  `None` when a path is not a plain relative path
/// or cannot be observed; the caller then binds the whole [`fingerprint`]
/// instead.
pub(crate) fn probe_digest(root: &Path, paths: &[String]) -> Option<String> {
    probe_digest_with_reads(root, paths, "").map(|(digest, _)| digest)
}

/// [`probe_digest`] together with the digest the worker reports for the
/// files it read (`read` marks them with `1`, in the order of `paths`):
/// each read path with the SHA-256 of the bytes observed now.
pub(crate) fn probe_digest_with_reads(
    root: &Path,
    paths: &[String],
    read: &str,
) -> Option<(String, String)> {
    let root = root.canonicalize().ok()?;
    let mut reads = Sha256::new();
    let mut marks = read.bytes();
    let mut witness = Witness {
        root: &root,
        digest: Sha256::new(),
        visited: BTreeSet::new(),
        entries: 0,
        bytes: 0,
    };
    witness
        .digest
        .update(b"depgraph-web-node-modules-probes-v1\0");
    for relative in paths {
        if relative
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == ".." || part.contains('\\'))
        {
            return None;
        }
        let was_read = marks.next() == Some(b'1');
        let candidate = root.join(relative);
        let observed = witness.observe(&candidate).ok()?;
        let content = match observed {
            Some((_, metadata)) if metadata.is_dir() => {
                witness.field(b"directory");
                None
            }
            Some((canonical, metadata)) if metadata.is_file() => {
                Some(witness.read_input(&canonical, &metadata).ok()?)
            }
            Some(_) => {
                witness.field(b"other");
                None
            }
            None => None,
        };
        if was_read {
            // A read file that is no longer a file cannot match the worker's.
            let observed = content.map_or("missing".to_owned(), |content| {
                format!("{:x}", Sha256::digest(&content))
            });
            reads.update(format!("{relative}\0{observed}\n"));
        }
    }
    Some((
        format!("{:x}", witness.digest.finalize()),
        format!("{:x}", reads.finalize()),
    ))
}

fn is_web_input(relative: &str) -> bool {
    let name = Path::new(relative)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name == "package.json"
        || [
            ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".astro",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

struct Witness<'a> {
    root: &'a Path,
    digest: Sha256,
    visited: BTreeSet<PathBuf>,
    entries: usize,
    bytes: u64,
}

impl Witness<'_> {
    fn field(&mut self, value: &[u8]) {
        self.digest.update((value.len() as u64).to_be_bytes());
        self.digest.update(value);
    }

    fn visit(&mut self, candidate: &Path, depth: usize) -> Result<()> {
        if depth > 128 {
            bail!("external declaration witness exceeds entry/depth limit");
        }
        let Some((canonical, metadata)) = self.observe(candidate)? else {
            return Ok(());
        };
        if metadata.is_dir() {
            if !self.visited.insert(canonical.clone()) {
                self.field(b"already-visited");
                return Ok(());
            }
            self.field(b"directory");
            let mut children = fs::read_dir(&canonical)?
                .take(MAX_ENTRIES.saturating_sub(self.entries) + 1)
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            if children.len() > MAX_ENTRIES.saturating_sub(self.entries) {
                bail!("external declaration directory entry limit exceeded");
            }
            children.sort();
            for child in children {
                self.visit(&child, depth + 1)?;
            }
        } else if metadata.is_file() && (is_input(candidate) || is_input(&canonical)) {
            self.read_input(&canonical, &metadata)?;
        } else {
            self.field(b"non-declaration");
        }
        Ok(())
    }

    /// Hashes the path, its absence, symlink target and canonical location;
    /// returns the canonical path and its metadata when it exists in `root`.
    fn observe(&mut self, candidate: &Path) -> Result<Option<(PathBuf, fs::Metadata)>> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            bail!("external declaration witness exceeds entry/depth limit");
        }
        let relative = candidate
            .strip_prefix(self.root)
            .context("external declaration path outside root")?;
        self.field(relative.to_string_lossy().as_bytes());
        let metadata = match fs::symlink_metadata(candidate) {
            Ok(value) => value,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                self.field(b"absent");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            self.field(b"symlink");
            let target = fs::read_link(candidate)?;
            if let Ok(relative) = target.strip_prefix(self.root) {
                self.field(b"root-relative-link");
                self.field(relative.to_string_lossy().as_bytes());
            } else {
                self.field(target.to_string_lossy().as_bytes());
            }
        }
        let canonical = match candidate.canonicalize() {
            Ok(value) if value.starts_with(self.root) => value,
            _ => {
                self.field(b"unavailable-or-outside-root");
                return Ok(None);
            }
        };
        self.field(
            canonical
                .strip_prefix(self.root)?
                .to_string_lossy()
                .as_bytes(),
        );
        let metadata = fs::metadata(&canonical)?;
        Ok(Some((canonical, metadata)))
    }

    fn read_input(&mut self, file: &Path, before: &fs::Metadata) -> Result<Vec<u8>> {
        self.bytes = self
            .bytes
            .checked_add(before.len())
            .context("external declaration byte count overflow")?;
        if before.len() > MAX_FILE_BYTES || self.bytes > MAX_BYTES {
            bail!("external declaration witness exceeds byte limit");
        }
        let mut content = Vec::new();
        fs::File::open(file)?
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut content)?;
        let after = fs::metadata(file)?;
        if content.len() as u64 != before.len()
            || before.len() != after.len()
            || before.modified()? != after.modified()?
        {
            bail!("external declaration changed during fingerprint");
        }
        self.field(b"input");
        self.field(&content);
        Ok(content)
    }
}

fn is_input(file: &Path) -> bool {
    file.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name == "package.json"
                || name.ends_with(".d.ts")
                || name.ends_with(".d.mts")
                || name.ends_with(".d.cts")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_content_and_absence_invalidate_without_runtime_content() -> Result<()> {
        let root = tempfile::tempdir()?;
        let absent = fingerprint(root.path(), ["src/index.ts"])?;
        let package = root.path().join("node_modules/library");
        fs::create_dir_all(&package)?;
        fs::write(package.join("package.json"), "{\"types\":\"index.d.ts\"}")?;
        fs::write(
            package.join("index.d.ts"),
            "export declare function create(): string;",
        )?;
        fs::write(package.join("index.js"), "throw new Error('never run');")?;
        let first = fingerprint(root.path(), ["src/index.ts"])?;
        assert_ne!(absent, first);
        fs::write(
            package.join("index.js"),
            "throw new Error('still never run');",
        )?;
        assert_eq!(first, fingerprint(root.path(), ["src/index.ts"])?);
        fs::write(
            package.join("index.d.ts"),
            "export declare function create(): number;",
        )?;
        assert_ne!(first, fingerprint(root.path(), ["src/index.ts"])?);
        Ok(())
    }

    #[test]
    fn non_web_inputs_do_not_scan_installed_declarations() -> Result<()> {
        let root = tempfile::tempdir()?;
        let inputs = ["main.go", "Cargo.toml"];
        let before = fingerprint(root.path(), inputs)?;
        let package = root.path().join("node_modules/library");
        fs::create_dir_all(&package)?;
        fs::File::create(package.join("index.d.ts"))?.set_len(MAX_FILE_BYTES + 1)?;
        assert_eq!(before, fingerprint(root.path(), inputs)?);
        assert!(fingerprint(root.path(), ["index.ts"]).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn input_symlinks_hash_content_even_after_a_non_input_alias_was_visited() -> Result<()> {
        let root = tempfile::tempdir()?;
        let package = root.path().join("node_modules/library");
        fs::create_dir_all(&package)?;
        for (alias, target) in [("index.d.ts", "a.snapshot"), ("package.json", "b.snapshot")] {
            fs::write(package.join(target), "one")?;
            std::os::unix::fs::symlink(target, package.join(alias))?;
            let before = fingerprint(root.path(), ["index.ts"])?;
            fs::write(package.join(target), "two")?;
            assert_ne!(before, fingerprint(root.path(), ["index.ts"])?);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn confined_links_are_hashed_but_outside_bytes_are_not_read() -> Result<()> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("node_modules/.pnpm/library"))?;
        fs::write(
            root.path().join("node_modules/.pnpm/library/index.d.ts"),
            "export {};",
        )?;
        std::os::unix::fs::symlink(".pnpm/library", root.path().join("node_modules/library"))?;
        std::os::unix::fs::symlink(outside.path(), root.path().join("node_modules/outside"))?;
        let first = fingerprint(root.path(), ["index.ts"])?;
        fs::write(outside.path().join("secret.d.ts"), "secret")?;
        assert_eq!(first, fingerprint(root.path(), ["index.ts"])?);
        fs::write(
            root.path().join("node_modules/.pnpm/library/index.d.ts"),
            "export type T = string;",
        )?;
        assert_ne!(first, fingerprint(root.path(), ["index.ts"])?);
        Ok(())
    }
    #[test]
    fn directory_collection_respects_remaining_entry_budget() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("a.d.ts"), "export {};")?;
        fs::write(root.path().join("b.d.ts"), "export {};")?;
        let canonical = root.path().canonicalize()?;
        let mut witness = Witness {
            root: &canonical,
            digest: Sha256::new(),
            visited: BTreeSet::new(),
            entries: MAX_ENTRIES - 1,
            bytes: 0,
        };
        assert!(witness.visit(&canonical, 0).is_err());
        Ok(())
    }
    /// Deterministic generator (xorshift64), so a failing case reproduces
    /// from its seed.
    struct Generator(u64);

    impl Generator {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    #[derive(Debug, PartialEq)]
    enum Observed {
        Absent,
        Directory,
        File(Vec<u8>),
    }

    fn observed(root: &Path, relative: &str) -> Observed {
        let path = root.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => Observed::Directory,
            Ok(_) => Observed::File(fs::read(&path).unwrap_or_default()),
            Err(_) => Observed::Absent,
        }
    }

    #[test]
    fn for_generated_trees_a_probe_digest_changes_exactly_when_a_probed_path_changes() -> Result<()>
    {
        const PATHS: [&str; 8] = [
            "node_modules",
            "node_modules/a",
            "node_modules/a/index.d.ts",
            "node_modules/a/package.json",
            "node_modules/b/index.d.ts",
            "packages/p/node_modules/a",
            "packages/p/node_modules/a/index.d.ts",
            "packages/p/node_modules/a/package.json",
        ];
        const CONTENTS: [&str; 3] = ["export {};", "export declare class A {}", ""];
        let mut checked = (0, 0);
        for seed in 1..=40_u64 {
            let root = tempfile::tempdir()?;
            let mut random = Generator(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let probed = PATHS
                .iter()
                .filter(|_| random.below(2) == 0)
                .map(|path| (*path).to_owned())
                .collect::<Vec<_>>();
            for step in 0..12 {
                let before = probed
                    .iter()
                    .map(|path| observed(root.path(), path))
                    .collect::<Vec<_>>();
                let digest = probe_digest(root.path(), &probed);
                let target = root.path().join(PATHS[random.below(PATHS.len())]);
                match random.below(3) {
                    0 => {
                        // A file cannot have children: replace any file on the way.
                        for ancestor in target.ancestors().skip(1) {
                            if ancestor.is_file() {
                                fs::remove_file(ancestor)?;
                            }
                        }
                        if target.is_dir() {
                            fs::remove_dir_all(&target)?;
                        }
                        fs::create_dir_all(target.parent().context("parent")?)?;
                        fs::write(&target, CONTENTS[random.below(CONTENTS.len())])?;
                    }
                    1 => {
                        if target.is_dir() {
                            fs::remove_dir_all(&target)?;
                        } else if target.is_file() {
                            fs::remove_file(&target)?;
                        }
                    }
                    _ => {
                        if target.is_file() {
                            fs::remove_file(&target)?;
                        }
                        if target
                            .ancestors()
                            .skip(1)
                            .all(|ancestor| !ancestor.is_file())
                        {
                            fs::create_dir_all(&target)?;
                        }
                    }
                }
                let after = probed
                    .iter()
                    .map(|path| observed(root.path(), path))
                    .collect::<Vec<_>>();
                let context = format!("seed {seed}, step {step}, probed {probed:?}");
                if before == after {
                    assert_eq!(probe_digest(root.path(), &probed), digest, "{context}");
                    checked.0 += 1;
                } else {
                    assert_ne!(probe_digest(root.path(), &probed), digest, "{context}");
                    checked.1 += 1;
                }
            }
        }
        // Both directions were exercised, not skipped by the generator.
        assert!(checked.0 > 100 && checked.1 > 100, "{checked:?}");
        Ok(())
    }
}
