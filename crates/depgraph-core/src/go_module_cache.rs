//! What the Go module cache holds for the entries of `go.sum`.
//!
//! The Go worker loads external modules from the module cache with the
//! network off, and Go only loads a module that `go.sum` lists. Go itself
//! checks an extracted module once, when it downloads it. The directories are
//! hashed again here, so that a changed, missing or half-extracted module is
//! never mistaken for the one an earlier result was made from.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{self, BufReader, Read as _},
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use depgraph_protocol::parallel::{available_threads, joined};
use sha2::{Digest, Sha256};

use crate::{cache::RACY_STAMP_WINDOW, worker::path_outside_root};

/// What one planning pass may read. A unit whose modules would go beyond it
/// runs again, as it does without a proof.
const MAX_READ: ModuleSize = ModuleSize {
    files: 400_000,
    bytes: 4 * 1024 * 1024 * 1024,
};
const MAX_READERS: usize = 4;
/// A larger `go.mod`, or recorded hash, is not read.
const MAX_SMALL_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Results that are used again within this time, or within that many times the
/// longest check, share one check of their modules. It looks at every file.
const SHARED_CHECK_AGE: Duration = Duration::from_secs(1);
const SHARED_CHECKS: u32 = 20;

/// The hashes that `go.sum` lists for one module version. Go refuses to load a
/// module whose `source` is empty.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ModuleChecksums {
    pub(crate) source: BTreeSet<String>,
    pub(crate) manifest: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ModuleVersion {
    pub(crate) module: String,
    pub(crate) version: String,
}

pub(crate) type ListedModules = BTreeMap<ModuleVersion, ModuleChecksums>;
pub(crate) type CachedModules = BTreeMap<ModuleVersion, CachedModule>;

/// The state of one module version in the cache, as an input of the witness.
/// Every state names the bytes found, so two equal states load equally.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CachedModule {
    pub(crate) source: CachedPart,
    pub(crate) manifest: CachedPart,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CachedPart {
    /// `go.sum` has no entry, so Go refuses to read it.
    Unlisted,
    /// Go doesn't find it, or finds a download that didn't finish.
    Absent,
    /// Go doesn't find it but has its download, and would extract that when a
    /// load needs the module.
    NotExtracted,
    /// Found, with this hash of what is there now.
    Found(String),
    /// Something other than plain readable files, or beyond the limits.
    Unreadable,
}

impl CachedPart {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Unlisted => "unlisted",
            Self::Absent => "absent",
            Self::NotExtracted => "not-extracted",
            Self::Found(hash) => hash,
            Self::Unreadable => "unreadable",
        }
    }

    /// Files that list several hashes contradict each other. Which of them Go
    /// goes by depends on their order.
    fn is_listed_in(&self, listed: &BTreeSet<String>) -> bool {
        matches!(self, Self::Found(hash) if listed.len() == 1 && listed.contains(hash))
    }
}

impl CachedModule {
    /// Whether everything Go may read of this module is there and is what
    /// `go.sum` says.
    pub(crate) fn is_proved(&self, checksums: &ModuleChecksums) -> bool {
        let source =
            self.source == CachedPart::Unlisted || self.source.is_listed_in(&checksums.source);
        source && self.manifest.is_listed_in(&checksums.manifest)
    }

    pub(crate) fn is_unreadable(&self) -> bool {
        self.source == CachedPart::Unreadable || self.manifest == CachedPart::Unreadable
    }
}

/// The module cache during one planning pass. Units share most of their
/// modules, and each is read once.
#[derive(Debug, Default)]
pub(crate) struct GoModuleCache {
    directory: Option<PathBuf>,
    /// The root whose worker finds the directory by itself.
    root: Option<PathBuf>,
    modules: BTreeMap<ModuleKey, KnownModule>,
    /// What Go recorded for the modules, and the size of all that was read of
    /// that.
    recorded: BTreeMap<ModuleKey, CachedModule>,
    recorded_size: ModuleSize,
    longest_check: Mutex<Duration>,
    /// The size of all that was read to see whether it had changed.
    read_again: Mutex<ModuleSize>,
    /// The modules of all results that may be used again.
    reused: Mutex<BTreeSet<ModuleKey>>,
    /// The modules that each witness was computed from.
    witnessed: BTreeMap<String, Vec<ModuleKey>>,
}

/// A module, and which of its parts `go.sum` lets Go read.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ModuleKey {
    version: ModuleVersion,
    reads_source: bool,
    reads_manifest: bool,
}

#[derive(Debug)]
struct KnownModule {
    size: ModuleSize,
    /// Absent until a unit whose modules are within the limits needs it.
    state: Option<CachedModule>,
    checked: Mutex<Checked>,
}

#[derive(Debug)]
struct Checked {
    freshness: Freshness,
    /// When it was last seen to be unchanged since it was hashed.
    at: Option<Instant>,
}

/// How to tell whether a module still is what its state says.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Freshness {
    /// A digest of the names and stamps of its files, just before they were
    /// last hashed.
    Stamped([u8; 32]),
    /// Only by hashing it again.
    Unstamped,
    /// It was seen to be another one.
    Changed,
}

impl Checked {
    fn is_unchanged_within(&self, max_age: Duration) -> bool {
        self.freshness != Freshness::Changed && self.at.is_some_and(|at| at.elapsed() < max_age)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ModuleSize {
    files: u64,
    bytes: u64,
}

impl ModuleSize {
    fn plus(self, other: Self) -> Self {
        Self {
            files: self.files.saturating_add(other.files),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }

    fn exceeds(self, limit: Self) -> bool {
        self.files > limit.files || self.bytes > limit.bytes
    }
}

impl GoModuleCache {
    /// The cache the Go worker uses when it scans `root`.
    pub(crate) fn of_worker(root: &Path) -> Self {
        let root = root.canonicalize().ok();
        Self {
            directory: root.as_deref().and_then(worker_module_cache),
            root,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn at(directory: &Path) -> Self {
        Self {
            directory: Some(directory.to_path_buf()),
            ..Self::default()
        }
    }

    /// The states as Go recorded them when it downloaded the modules. What
    /// they don't prove, [`states`](Self::states) doesn't prove either, and
    /// they cost next to nothing.
    pub(crate) fn recorded_states(&mut self, listed: &ListedModules) -> CachedModules {
        self.recorded_states_within(listed, MAX_READ)
    }

    fn recorded_states_within(
        &mut self,
        listed: &ListedModules,
        limit: ModuleSize,
    ) -> CachedModules {
        let keys = module_keys(listed);
        let unknown = keys
            .iter()
            .filter(|key| !self.recorded.contains_key(key))
            .cloned()
            .collect::<Vec<_>>();
        let size = in_parallel(&unknown, |key| self.recorded_size_of(key))
            .into_iter()
            .fold(self.recorded_size, ModuleSize::plus);
        if size.exceeds(limit) {
            return unreadable(&keys);
        }
        let states = in_parallel(&unknown, |key| self.read(key, recorded_source));
        self.recorded.extend(unknown.into_iter().zip(states));
        self.recorded_size = size;
        let states = keys.iter().map(|key| self.recorded[key].clone()).collect();
        by_version(&keys, states)
    }

    pub(crate) fn states(&mut self, listed: &ListedModules) -> CachedModules {
        self.states_within(listed, MAX_READ)
    }

    fn states_within(&mut self, listed: &ListedModules, limit: ModuleSize) -> CachedModules {
        let keys = module_keys(listed);
        let unknown = keys
            .iter()
            .filter(|key| !self.modules.contains_key(key))
            .cloned()
            .collect::<Vec<_>>();
        let known = in_parallel(&unknown, |key| {
            let (size, freshness) = self.look_at(key);
            KnownModule {
                size,
                state: None,
                checked: Mutex::new(Checked {
                    freshness,
                    at: None,
                }),
            }
        });
        self.modules.extend(unknown.into_iter().zip(known));

        let mut unread = keys
            .iter()
            .filter(|key| self.modules[key].state.is_none())
            .collect::<Vec<_>>();
        let read = (self.modules.iter())
            .filter(|(key, module)| module.state.is_some() || unread.binary_search(key).is_ok())
            .map(|(_, module)| module.size)
            .fold(ModuleSize::default(), ModuleSize::plus);
        if read.exceeds(limit) {
            return unreadable(&keys);
        }

        // The largest first, so that none is left to one reader at the end.
        unread.sort_by_key(|key| Reverse(self.modules[key].size.bytes));
        let states = in_parallel(&unread, |key| {
            let size = self.modules[key].size;
            self.read(key, |paths| hash_source(paths, size.bytes))
        });
        for (key, state) in unread.into_iter().zip(states) {
            if let Some(module) = self.modules.get_mut(key) {
                module.state = Some(state);
            }
        }
        let states = keys
            .iter()
            .filter_map(|key| self.modules[key].state.clone());
        let states = states.collect();
        by_version(&keys, states)
    }

    /// Notes that the witness with this fingerprint was computed from `listed`.
    pub(crate) fn note_witness(&mut self, fingerprint: &str, listed: &ListedModules) {
        self.witnessed
            .insert(fingerprint.to_owned(), module_keys(listed));
    }

    /// Whether the modules of a noted witness still are what they were when it
    /// was computed. A result computed meanwhile belongs to it only then.
    pub(crate) fn still_holds(&self, fingerprint: &str) -> bool {
        self.held_within(fingerprint, Duration::ZERO)
    }

    /// Whether they were so a moment ago, for a result that is used again.
    /// Many are, one after another. What changes in between is only found by
    /// [`reused_still_hold`](Self::reused_still_hold).
    pub(crate) fn held_lately(&self, fingerprint: &str) -> bool {
        let max_age = *lock(&self.longest_check) * SHARED_CHECKS;
        let holds = self.held_within(fingerprint, max_age.max(SHARED_CHECK_AGE));
        if holds {
            let keys = self.witnessed.get(fingerprint).into_iter().flatten();
            lock(&self.reused).extend(keys.cloned());
        }
        holds
    }

    /// Whether everything that the results used again were made from is still
    /// there, once no unit runs any more. What wasn't there took no part in
    /// them, and Go may have downloaded or extracted it since.
    pub(crate) fn reused_still_hold(&self) -> bool {
        let reused = lock(&self.reused);
        if reused.is_empty() || self.directory.is_none() {
            return true;
        }
        let keys = reused.iter().collect::<Vec<_>>();
        self.is_same_directory()
            && in_parallel(&keys, |key| self.still_has_what_was_found(key))
                .into_iter()
                .all(|holds| holds)
    }

    fn still_has_what_was_found(&self, key: &ModuleKey) -> bool {
        let Some((module, state)) =
            (self.modules.get(key)).and_then(|module| Some((module, module.state.as_ref()?)))
        else {
            return false;
        };
        let is_found = |part: &CachedPart| matches!(part, CachedPart::Found(_));
        let found = ModuleKey {
            version: key.version.clone(),
            reads_source: is_found(&state.source),
            reads_manifest: is_found(&state.manifest),
        };
        let (size, now) = self.look_at(&found);
        // What wasn't found may have a size, too.
        if size.exceeds(module.size) {
            return false;
        }
        if now != Freshness::Unstamped && now == lock(&module.checked).freshness {
            return true;
        }
        let now = self.read(&found, |paths| hash_source(paths, size.bytes));
        (!found.reads_source || now.source == state.source)
            && (!found.reads_manifest || now.manifest == state.manifest)
    }

    fn is_same_directory(&self) -> bool {
        self.root
            .as_deref()
            .is_none_or(|root| worker_module_cache(root) == self.directory)
    }

    fn held_within(&self, fingerprint: &str, max_age: Duration) -> bool {
        let started = Instant::now();
        let Some(keys) = self
            .witnessed
            .get(fingerprint)
            .filter(|_| self.is_same_directory())
        else {
            return false;
        };
        let to_check = keys
            .iter()
            .filter(|key| {
                let module = self.modules.get(key);
                !module.is_some_and(|module| lock(&module.checked).is_unchanged_within(max_age))
            })
            .collect::<Vec<_>>();
        if to_check.is_empty() {
            return true;
        }
        let is_unchanged = in_parallel(&to_check, |key| self.is_unchanged(key, max_age))
            .into_iter()
            .all(|is_unchanged| is_unchanged);
        let mut longest = lock(&self.longest_check);
        *longest = started.elapsed().max(*longest);
        is_unchanged
    }

    fn is_unchanged(&self, key: &ModuleKey, max_age: Duration) -> bool {
        let Some(module) = self.modules.get(key) else {
            return false;
        };
        let mut checked = lock(&module.checked);
        if checked.freshness == Freshness::Changed {
            return false;
        }
        if checked.is_unchanged_within(max_age) {
            return true;
        }
        let started = Instant::now();
        let (size, now) = self.look_at(key);
        if now == Freshness::Unstamped || now != checked.freshness {
            // The same bytes have the same size, so no more is read than before.
            let has_same_size = size == module.size;
            if has_same_size && !self.may_read_again(size) {
                return false;
            }
            let hash = |paths: &ModulePaths| hash_source(paths, size.bytes);
            let is_unchanged =
                has_same_size && module.state.as_ref() == Some(&self.read(key, hash));
            checked.freshness = if is_unchanged {
                now
            } else {
                Freshness::Changed
            };
        }
        checked.at = Some(started);
        checked.freshness != Freshness::Changed
    }

    /// A module without trusted stamps is read for every result that is stored.
    /// That ends when all together would exceed what one scan may read.
    fn may_read_again(&self, size: ModuleSize) -> bool {
        let mut read_again = lock(&self.read_again);
        let all = read_again.plus(size);
        if all.exceeds(MAX_READ) {
            return false;
        }
        *read_again = all;
        true
    }

    fn paths(&self, key: &ModuleKey) -> Option<ModulePaths> {
        ModulePaths::of(self.directory.as_deref()?, &key.version)
    }

    /// The size of the files that [`recorded_states`](Self::recorded_states)
    /// reads.
    fn recorded_size_of(&self, key: &ModuleKey) -> ModuleSize {
        let Some(paths) = self.paths(key) else {
            return ModuleSize::default();
        };
        [(key.reads_source, "ziphash"), (key.reads_manifest, "mod")]
            .into_iter()
            .filter(|(is_read, _)| *is_read)
            .filter_map(|(_, extension)| fs::metadata(paths.beside_download(extension)).ok())
            .map(|metadata| ModuleSize {
                files: 1,
                bytes: metadata.len(),
            })
            .fold(ModuleSize::default(), ModuleSize::plus)
    }

    fn look_at(&self, key: &ModuleKey) -> (ModuleSize, Freshness) {
        let mut size = ModuleSize::default();
        let Some(paths) = self.paths(key) else {
            return (size, Freshness::Unstamped);
        };
        let source = key.reads_source.then(|| paths.source_files());
        let mut stamps = String::new();
        let mut is_stamped = true;
        if let Some(Err(error)) = &source {
            is_stamped = error.kind() == io::ErrorKind::NotFound;
            writeln!(stamps, "no source, download: {}", paths.has_download())
                .expect("writing to a string");
        }
        let source = source.and_then(Result::ok);
        let recorded = source.as_ref().map(|_| paths.beside_download("ziphash"));
        let manifest = key.reads_manifest.then(|| paths.beside_download("mod"));
        for path in (source.iter().flat_map(BTreeMap::values))
            .chain(&recorded)
            .chain(&manifest)
        {
            let metadata = match fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    writeln!(stamps, "{path:?} {:?}", error.kind()).expect("writing to a string");
                    is_stamped &= error.kind() == io::ErrorKind::NotFound;
                    continue;
                }
            };
            size.files += 1;
            size.bytes += metadata.len();
            match module_file_stamp(&metadata) {
                Some(stamp) => {
                    writeln!(stamps, "{path:?} {stamp:?}").expect("writing to a string");
                }
                None => is_stamped = false,
            }
        }
        let freshness = if is_stamped {
            Freshness::Stamped(Sha256::digest(stamps).into())
        } else {
            Freshness::Unstamped
        };
        (size, freshness)
    }

    fn read(
        &self,
        key: &ModuleKey,
        source: impl Fn(&ModulePaths) -> io::Result<String>,
    ) -> CachedModule {
        let paths = self.paths(key);
        let part = |is_listed: bool, hash: &dyn Fn(&ModulePaths) -> io::Result<String>| {
            if !is_listed {
                return CachedPart::Unlisted;
            }
            match paths.as_ref().map(hash) {
                Some(Ok(hash)) => CachedPart::Found(hash),
                Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => {
                    CachedPart::Unreadable
                }
                Some(Err(_)) | None => CachedPart::Absent,
            }
        };
        CachedModule {
            source: match part(key.reads_source, &source) {
                CachedPart::Absent if paths.as_ref().is_some_and(ModulePaths::has_download) => {
                    CachedPart::NotExtracted
                }
                source => source,
            },
            manifest: part(key.reads_manifest, &hash_manifest),
        }
    }
}

/// Sorted, like the modules they come from.
fn module_keys(listed: &ListedModules) -> Vec<ModuleKey> {
    listed
        .iter()
        .map(|(version, checksums)| ModuleKey {
            version: version.clone(),
            reads_source: !checksums.source.is_empty(),
            reads_manifest: !checksums.manifest.is_empty(),
        })
        .collect()
}

fn by_version(keys: &[ModuleKey], states: Vec<CachedModule>) -> CachedModules {
    keys.iter()
        .map(|key| key.version.clone())
        .zip(states)
        .collect()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unreadable(keys: &[ModuleKey]) -> CachedModules {
    let module = CachedModule {
        source: CachedPart::Unreadable,
        manifest: CachedPart::Unreadable,
    };
    by_version(keys, vec![module; keys.len()])
}

#[cfg(unix)]
fn module_file_stamp(metadata: &fs::Metadata) -> Option<impl std::fmt::Debug + use<>> {
    crate::cache::file_stamp_from_metadata(metadata, RACY_STAMP_WINDOW)
}

/// Enough to notice a change during one scan: every write sets the time.
#[cfg(not(unix))]
fn module_file_stamp(metadata: &fs::Metadata) -> Option<impl std::fmt::Debug + use<>> {
    let modified = metadata.modified().ok()?;
    let is_settled = modified.checked_add(RACY_STAMP_WINDOW)? < std::time::SystemTime::now();
    (metadata.is_file() && is_settled).then_some((metadata.len(), modified))
}

/// Finds the directory as the worker does: `GOMODCACHE`, then `GOPATH`, then
/// `go` under the home directory, leaving out paths inside the scanned root.
/// The worker is only given the ones that exist, so the others don't count.
fn worker_module_cache(canonical_root: &Path) -> Option<PathBuf> {
    module_cache_of(canonical_root, |key| {
        std::env::var_os(key).map(PathBuf::from)
    })
}

fn module_cache_of(
    canonical_root: &Path,
    variable: impl Fn(&str) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let set = |key: &str| path_outside_root(canonical_root, &variable(key)?);
    if let Some(directory) = set("GOMODCACHE") {
        return Some(directory);
    }
    let go_path = match set("GOPATH") {
        // Go reads such a value as a list.
        Some(path) if std::env::split_paths(&path).count() != 1 => return None,
        Some(path) => path,
        None => {
            let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
            set(home)?.join("go")
        }
    };
    path_outside_root(canonical_root, &go_path.join("pkg").join("mod"))
}

/// A few items that take long each. The shared helpers count on many short
/// ones.
fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let work_on = || {
        std::iter::from_fn(|| {
            let index = next.fetch_add(1, Ordering::Relaxed);
            items.get(index).map(|item| (index, work(item)))
        })
        .collect::<Vec<_>>()
    };
    let readers = available_threads().min(MAX_READERS).min(items.len());
    let mut done = std::thread::scope(|scope| {
        let others = (1..readers)
            .map(|_| scope.spawn(work_on))
            .collect::<Vec<_>>();
        let mut done = work_on();
        done.extend(others.into_iter().flat_map(joined));
        done
    });
    done.sort_unstable_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

struct ModulePaths {
    /// `module@version`, which starts every name in the hash of the source.
    name: String,
    source: PathBuf,
    /// The path of the files beside the download, without their extension.
    download: PathBuf,
}

impl ModulePaths {
    fn of(directory: &Path, module: &ModuleVersion) -> Option<Self> {
        let path = escape(&module.module)?;
        let version = escape(&module.version)?;
        Some(Self {
            name: format!("{}@{}", module.module, module.version),
            source: directory.join(format!("{path}@{version}")),
            download: directory
                .join("cache/download")
                .join(path)
                .join("@v")
                .join(version),
        })
    }

    /// Every file of the extracted module, under the name it has in the hash.
    fn source_files(&self) -> io::Result<BTreeMap<String, PathBuf>> {
        self.expect_finished_download()?;
        let mut files = BTreeMap::new();
        for (index, entry) in walkdir::WalkDir::new(&self.source).into_iter().enumerate() {
            if index as u64 > MAX_READ.files {
                return Err(io::Error::other("a module holds too many files"));
            }
            let entry = entry?;
            if entry.file_type().is_dir() {
                continue;
            }
            if !entry.file_type().is_file() {
                return Err(io::Error::other(
                    "a module holds something other than files",
                ));
            }
            let relative = entry
                .path()
                .strip_prefix(&self.source)
                .map_err(io::Error::other)?
                .components()
                .map(|part| part.as_os_str().to_str())
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| io::Error::other("a file name is not UTF-8"))?
                .join("/");
            files.insert(format!("{}/{relative}", self.name), entry.into_path());
        }
        Ok(files)
    }

    /// Go takes a directory with the mark of an unfinished download for one
    /// that isn't there.
    fn expect_finished_download(&self) -> io::Result<()> {
        if self.beside_download("partial").try_exists()? {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(())
    }

    fn has_download(&self) -> bool {
        self.beside_download("zip").exists()
    }

    fn beside_download(&self, extension: &str) -> PathBuf {
        let mut path = self.download.clone().into_os_string();
        path.push(".");
        path.push(extension);
        path.into()
    }
}

/// The name of a module or version in the cache. Names that can't be a plain
/// path under it have no place there.
fn escape(name: &str) -> Option<String> {
    let is_plain = name.is_ascii()
        && !name.contains(['!', '\\', ':'])
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.'));
    is_plain.then(|| crate::go_dependency_witness::escape_module_path(name))
}

/// The hash `go mod verify` computes for an extracted module.
fn hash_source(paths: &ModulePaths, max_bytes: u64) -> io::Result<String> {
    // First, because `look_at` measures nothing of a source that isn't there.
    let files = paths.source_files()?;
    let recorded = read_small_file(&paths.beside_download("ziphash"))?;
    let hash = hash_files(&files, max_bytes)?;
    if recorded.trim_ascii() != hash.as_bytes() {
        // Go compares the recorded hash with `go.sum` and never looks at the
        // files again, so both are part of what it will do.
        return Ok(format!("{hash} recorded as {:x}", Sha256::digest(recorded)));
    }
    Ok(hash)
}

/// The hash that Go recorded for an extracted module.
fn recorded_source(paths: &ModulePaths) -> io::Result<String> {
    paths.expect_finished_download()?;
    fs::metadata(&paths.source)?;
    let recorded = read_small_file(&paths.beside_download("ziphash"))?;
    let recorded = str::from_utf8(&recorded).map_err(io::Error::other)?;
    Ok(recorded.trim().to_owned())
}

fn hash_manifest(paths: &ModulePaths) -> io::Result<String> {
    let manifest = read_small_file(&paths.beside_download("mod"))?;
    hash_list([Ok(("go.mod", Sha256::digest(manifest).into()))])
}

/// Reads a file of which Go reads all at once. Anything else in its place, and
/// a file beyond the limit, is an error before it is read.
fn read_small_file(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_SMALL_FILE_BYTES {
        return Err(io::Error::other("not a file within the limits"));
    }
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(MAX_SMALL_FILE_BYTES + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > MAX_SMALL_FILE_BYTES {
        return Err(io::Error::other("a file grew beyond the limits"));
    }
    Ok(contents)
}

/// It is an error if the files hold more, because they grow meanwhile.
fn hash_files(files: &BTreeMap<String, PathBuf>, max_bytes: u64) -> io::Result<String> {
    let mut bytes_left = max_bytes;
    hash_list(files.iter().map(|(name, path)| {
        let mut hasher = Sha256::new();
        let file = fs::File::open(path)?.take(bytes_left.saturating_add(1));
        let read = io::copy(&mut BufReader::with_capacity(64 * 1024, file), &mut hasher)?;
        bytes_left = bytes_left
            .checked_sub(read)
            .ok_or_else(|| io::Error::other("a module grew beyond the limits"))?;
        Ok((name.as_str(), hasher.finalize().into()))
    }))
}

/// `h1:`, the only hash of `go.sum`: the SHA-256 of a list of the files with
/// the SHA-256 of each.
fn hash_list<'a>(
    files: impl IntoIterator<Item = io::Result<(&'a str, [u8; 32])>>,
) -> io::Result<String> {
    let mut list = String::new();
    for file in files {
        let (name, digest) = file?;
        writeln!(list, "{}  {name}", hex::encode(digest)).expect("writing to a string");
    }
    Ok(format!("h1:{}", base64(&Sha256::digest(list))))
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let bits = (0..3).fold(0_u32, |bits, index| {
            bits << 8 | u32::from(group.get(index).copied().unwrap_or(0))
        });
        for index in 0..4 {
            let digit = if index <= group.len() {
                DIGITS[(bits >> (18 - 6 * index)) as usize & 63]
            } else {
                b'='
            };
            encoded.push(char::from(digit));
        }
    }
    encoded
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const SOURCE_SUM: &str = "h1:aSz6VKgj6iSd0ftpcOWDGEG21PTx7EGMsj+x4U25LlY=";
    const MANIFEST_SUM: &str = "h1:NY0rImZAvmUZ3TY8mf0oZXbr+Mn9yiWCZuzW2pAQfBA=";

    /// The checksums of the module that [`install_module`] installs.
    pub(crate) fn go_sum() -> String {
        format!(
            "example.test/Dep v1.0.0 {SOURCE_SUM}\nexample.test/Dep v1.0.0/go.mod {MANIFEST_SUM}\n"
        )
    }

    /// What [`go_sum`] lists.
    pub(crate) fn listed() -> ListedModules {
        BTreeMap::from([(version("example.test/Dep"), checksums())])
    }

    fn download_directory(cache: &Path) -> PathBuf {
        cache.join("cache/download/example.test/!dep/@v")
    }

    fn version(module: &str) -> ModuleVersion {
        ModuleVersion {
            module: module.to_owned(),
            version: "v1.0.0".to_owned(),
        }
    }

    /// Puts `example.test/Dep@v1.0.0` into a module cache as Go does.
    pub(crate) fn install_module(cache: &Path) -> PathBuf {
        let source = cache.join("example.test/!dep@v1.0.0");
        let download = download_directory(cache);
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::create_dir_all(&download).unwrap();
        fs::write(source.join("go.mod"), "module example.test/Dep\n").unwrap();
        fs::write(source.join("dep.go"), "package dep\n").unwrap();
        fs::write(source.join("sub/a.go"), "package sub\n").unwrap();
        fs::write(download.join("v1.0.0.mod"), "module example.test/Dep\n").unwrap();
        fs::write(download.join("v1.0.0.ziphash"), SOURCE_SUM).unwrap();
        source
    }

    fn checksums() -> ModuleChecksums {
        ModuleChecksums {
            source: BTreeSet::from([SOURCE_SUM.to_owned()]),
            manifest: BTreeSet::from([MANIFEST_SUM.to_owned()]),
        }
    }

    fn state(cache: &Path, checksums: &ModuleChecksums) -> CachedModule {
        let module = version("example.test/Dep");
        GoModuleCache::at(cache)
            .states(&BTreeMap::from([(module.clone(), checksums.clone())]))
            .remove(&module)
            .unwrap()
    }

    #[test]
    fn a_module_is_proved_by_the_hash_go_records() {
        let cache = tempfile::tempdir().unwrap();
        let checksums = checksums();
        let absent = state(cache.path(), &checksums);
        assert_eq!(absent.source, CachedPart::Absent);
        assert!(!absent.is_proved(&checksums));

        install_module(cache.path());
        let found = state(cache.path(), &checksums);
        assert_eq!(found.source, CachedPart::Found(SOURCE_SUM.to_owned()));
        assert_eq!(found.manifest, CachedPart::Found(MANIFEST_SUM.to_owned()));
        assert!(found.is_proved(&checksums));

        // Go never loads the source of a module whose `go.mod` alone is listed.
        let manifest_only = ModuleChecksums {
            source: BTreeSet::new(),
            ..checksums.clone()
        };
        let unlisted = state(cache.path(), &manifest_only);
        assert_eq!(unlisted.source, CachedPart::Unlisted);
        assert!(unlisted.is_proved(&manifest_only));
        let source_only = ModuleChecksums {
            manifest: BTreeSet::new(),
            ..checksums
        };
        assert!(!state(cache.path(), &source_only).is_proved(&source_only));
    }

    #[test]
    fn any_change_of_a_module_is_another_state_without_proof() {
        type Change = fn(&Path, &Path);
        let changes: [(&str, Change); 7] = [
            ("an edited file", |source, _| {
                fs::write(source.join("dep.go"), "package dep // edited\n").unwrap();
            }),
            ("an added file", |source, _| {
                fs::write(source.join("sub/b.go"), "package sub\n").unwrap();
            }),
            ("a removed file", |source, _| {
                fs::remove_file(source.join("sub/a.go")).unwrap();
            }),
            ("an unfinished download", |_, download| {
                fs::write(download.join("v1.0.0.partial"), "").unwrap();
            }),
            ("no recorded hash", |_, download| {
                fs::remove_file(download.join("v1.0.0.ziphash")).unwrap();
            }),
            ("another recorded hash", |_, download| {
                fs::write(download.join("v1.0.0.ziphash"), MANIFEST_SUM).unwrap();
            }),
            ("another manifest", |_, download| {
                fs::write(download.join("v1.0.0.mod"), "module example.test/other\n").unwrap();
            }),
        ];
        for (name, change) in changes {
            let cache = tempfile::tempdir().unwrap();
            let source = install_module(cache.path());
            let before = state(cache.path(), &checksums());
            change(&source, &download_directory(cache.path()));
            let after = state(cache.path(), &checksums());
            assert_ne!(before, after, "{name}");
            assert!(!after.is_proved(&checksums()), "{name}");
        }
    }

    #[test]
    fn a_download_that_go_would_extract_is_a_state_of_its_own() {
        let cache = tempfile::tempdir().unwrap();
        let source = install_module(cache.path());
        let download = download_directory(cache.path());
        fs::write(download.join("v1.0.0.zip"), "").unwrap();
        assert!(state(cache.path(), &checksums()).is_proved(&checksums()));
        fs::remove_dir_all(source).unwrap();
        let state = state(cache.path(), &checksums());
        assert_eq!(state.source, CachedPart::NotExtracted);
        assert!(!state.is_proved(&checksums()));

        // Once its stamps are trusted, it isn't read again to see a change.
        std::thread::sleep(RACY_STAMP_WINDOW + Duration::from_millis(50));
        let mut cache = GoModuleCache::at(cache.path());
        cache.states(&listed());
        cache.note_witness("witness", &listed());
        assert!(cache.still_holds("witness"));
        assert_eq!(*lock(&cache.read_again), ModuleSize::default());
        fs::remove_file(download.join("v1.0.0.zip")).unwrap();
        assert!(!cache.still_holds("witness"));
    }

    #[test]
    fn modules_beyond_the_limits_are_not_read_whatever_was_read_before() {
        let cache = tempfile::tempdir().unwrap();
        install_module(cache.path());
        let one = listed();
        let two = BTreeMap::from([
            (version("example.test/Dep"), checksums()),
            (version("example.test/absent"), checksums()),
        ]);
        let mut read = GoModuleCache::at(cache.path());
        let size = {
            read.states(&one);
            read.modules.values().next().unwrap().size
        };
        assert_eq!(size.files, 5);
        for limit in [
            ModuleSize {
                files: size.files - 1,
                ..size
            },
            ModuleSize {
                bytes: size.bytes - 1,
                ..size
            },
        ] {
            for modules in [&one, &two] {
                let states = read.states_within(modules, limit);
                assert_eq!(states.len(), modules.len());
                assert!(states.values().all(CachedModule::is_unreadable));
            }
        }
        for modules in [&one, &two] {
            let states = read.states_within(modules, size);
            assert!(states[&version("example.test/Dep")].is_proved(&checksums()));
        }
    }

    #[test]
    fn what_go_recorded_is_read_only_within_the_limits() {
        let directory = tempfile::tempdir().unwrap();
        install_module(directory.path());
        let is_proved =
            |states: CachedModules| states[&version("example.test/Dep")].is_proved(&checksums());
        let size = {
            let mut cache = GoModuleCache::at(directory.path());
            assert!(is_proved(cache.recorded_states(&listed())));
            // Every module counts once, however many units use it.
            assert!(is_proved(cache.recorded_states(&listed())));
            cache.recorded_size
        };
        assert_eq!(size.files, 2);
        let too_few_bytes = ModuleSize {
            bytes: size.bytes - 1,
            ..size
        };
        let mut cache = GoModuleCache::at(directory.path());
        let states = cache.recorded_states_within(&listed(), too_few_bytes);
        assert!(states.values().all(CachedModule::is_unreadable));
        assert!(cache.recorded.is_empty());
        assert!(is_proved(cache.recorded_states_within(&listed(), size)));

        for extension in ["mod", "ziphash"] {
            let path = download_directory(directory.path()).join(format!("v1.0.0.{extension}"));
            let contents = fs::read(&path).unwrap();
            // It takes no space on the disk.
            let file = fs::File::create(&path).unwrap();
            file.set_len(MAX_SMALL_FILE_BYTES + 1).unwrap();
            let mut cache = GoModuleCache::at(directory.path());
            for states in [cache.recorded_states(&listed()), cache.states(&listed())] {
                assert!(
                    states.values().all(CachedModule::is_unreadable),
                    "{extension}"
                );
            }
            fs::write(&path, contents).unwrap();
        }
    }

    #[test]
    fn a_change_after_the_modules_were_read_is_noticed() {
        let directory = tempfile::tempdir().unwrap();
        let listed = listed();
        let read = || {
            let mut cache = GoModuleCache::at(directory.path());
            cache.states(&listed);
            cache.note_witness("witness", &listed);
            cache
        };
        let is_unchanged = |cache: &GoModuleCache| cache.still_holds("witness");
        let has_stamps = |cache: &GoModuleCache| {
            (cache.modules.values()).all(|module| {
                matches!(
                    module.checked.lock().unwrap().freshness,
                    Freshness::Stamped(_)
                )
            })
        };
        let absent = read();
        assert!(is_unchanged(&absent));
        assert!(!absent.still_holds("another witness"));
        let source = install_module(directory.path());
        assert!(!is_unchanged(&absent));

        // Files written just now have no trusted stamps, those left alone for
        // a while have. A module without them is hashed until it gets some.
        let hashed = read();
        assert!(!has_stamps(&hashed));
        assert!(is_unchanged(&hashed));
        assert!(!has_stamps(&hashed));
        std::thread::sleep(RACY_STAMP_WINDOW + std::time::Duration::from_millis(50));
        assert!(is_unchanged(&hashed));
        assert!(has_stamps(&hashed));
        let stamped = [read(), read()];
        assert!(stamped.iter().all(has_stamps));

        // An added file and an edited one count, and so does a change that was
        // taken back after it was noticed.
        for (cache, (file, contents)) in
            (stamped.iter()).zip([("sub/b.go", "package sub\n"), ("dep.go", "package Dep\n")])
        {
            let before = fs::read(source.join(file)).ok();
            fs::write(source.join(file), contents).unwrap();
            assert!(!is_unchanged(cache), "{file}");
            match before {
                Some(before) => fs::write(source.join(file), before).unwrap(),
                None => fs::remove_file(source.join(file)).unwrap(),
            }
            assert!(!is_unchanged(cache), "{file}");
            assert!(is_unchanged(&hashed), "{file}");
        }
    }

    #[test]
    fn what_go_downloads_meanwhile_takes_back_no_result() {
        let directory = tempfile::tempdir().unwrap();
        let source = install_module(directory.path());
        let download = download_directory(directory.path());
        let manifest = download.join("v1.0.0.mod");
        fs::write(download.join("v1.0.0.zip"), "").unwrap();
        let reuse = || {
            let mut cache = GoModuleCache::at(directory.path());
            cache.states(&listed());
            cache.note_witness("witness", &listed());
            assert!(cache.reused_still_hold());
            assert!(cache.held_lately("witness"));
            assert!(cache.reused_still_hold());
            cache
        };
        fs::remove_dir_all(&source).unwrap();
        let not_extracted = reuse();
        fs::remove_file(&manifest).unwrap();
        let not_downloaded = reuse();
        install_module(directory.path());
        let present = reuse();
        for cache in [&not_extracted, &not_downloaded] {
            assert!(!cache.still_holds("witness"));
            assert!(cache.reused_still_hold());
        }
        fs::write(source.join("dep.go"), "package dep // edited\n").unwrap();
        let hold = || [&not_extracted, &not_downloaded, &present].map(|it| it.reused_still_hold());
        assert_eq!(hold(), [true, true, false]);
        fs::write(manifest, "module example.test/other\n").unwrap();
        assert_eq!(hold(), [false, true, false]);
    }

    #[test]
    fn nothing_is_read_for_a_source_that_is_not_there() {
        let directory = tempfile::tempdir().unwrap();
        let source = install_module(directory.path());
        // Its recorded hash would be an error.
        let recorded = download_directory(directory.path()).join("v1.0.0.ziphash");
        let file = fs::File::create(recorded).unwrap();
        file.set_len(MAX_SMALL_FILE_BYTES + 1).unwrap();
        let source_state = || state(directory.path(), &checksums()).source;
        assert_eq!(source_state(), CachedPart::Unreadable);
        fs::remove_dir_all(source).unwrap();
        assert_eq!(source_state(), CachedPart::Absent);
    }

    /// Nothing proves such a module, but nothing has to if nothing requires it.
    #[test]
    fn a_module_without_a_recorded_hash_takes_back_no_result() {
        let directory = tempfile::tempdir().unwrap();
        let source = install_module(directory.path());
        let recorded = download_directory(directory.path()).join("v1.0.0.ziphash");
        fs::remove_file(&recorded).unwrap();
        let mut cache = GoModuleCache::at(directory.path());
        cache.states(&listed());
        cache.note_witness("witness", &listed());
        assert!(cache.held_lately("witness"));
        assert!(cache.reused_still_hold());
        fs::remove_dir_all(source).unwrap();
        assert!(cache.reused_still_hold());
        install_module(directory.path());
        assert!(cache.reused_still_hold());
    }

    #[test]
    fn modules_without_trusted_stamps_are_not_read_forever() {
        let directory = tempfile::tempdir().unwrap();
        let source = install_module(directory.path());
        let future = std::time::SystemTime::now() + Duration::from_secs(3_600);
        let file = fs::File::options().write(true).open(source.join("dep.go"));
        file.unwrap().set_modified(future).unwrap();
        let mut cache = GoModuleCache::at(directory.path());
        cache.states(&listed());
        cache.note_witness("witness", &listed());
        assert!(cache.still_holds("witness"));
        assert!(cache.held_lately("witness"));
        *lock(&cache.read_again) = MAX_READ;
        assert!(!cache.still_holds("witness"));
        // The last check of a scan reads every module once.
        assert!(cache.reused_still_hold());
    }

    #[test]
    fn a_module_of_another_size_is_not_read_again() {
        let directory = tempfile::tempdir().unwrap();
        let source = install_module(directory.path());
        let mut cache = GoModuleCache::at(directory.path());
        cache.states(&listed());
        cache.note_witness("witness", &listed());
        assert!(cache.held_lately("witness"));
        // It takes no space on the disk, but minutes to read.
        let file = fs::File::create(source.join("dep.go")).unwrap();
        if file.set_len(1 << 42).is_err() {
            return;
        }
        assert!(!cache.reused_still_hold());
        assert!(!cache.still_holds("witness"));
    }

    /// Go makes the directory in the first scan that needs a module.
    #[test]
    fn a_cache_that_is_made_meanwhile_takes_back_no_result() {
        let root = tempfile::tempdir().unwrap();
        let mut cache = GoModuleCache {
            root: Some(root.path().to_path_buf()),
            ..GoModuleCache::default()
        };
        cache.states(&listed());
        cache.note_witness("witness", &listed());
        assert!(cache.reused_still_hold());
        lock(&cache.reused).extend(module_keys(&listed()));
        assert!(cache.reused_still_hold());
    }

    #[test]
    fn a_change_counts_only_for_the_witnesses_that_list_the_module() {
        let directory = tempfile::tempdir().unwrap();
        let source = install_module(directory.path());
        let module = |name: &str| BTreeMap::from([(version(name), checksums())]);
        let mut cache = GoModuleCache::at(directory.path());
        for name in ["example.test/Dep", "example.test/absent"] {
            cache.states(&module(name));
            cache.note_witness(name, &module(name));
        }
        fs::write(source.join("dep.go"), "package Dep\n").unwrap();
        assert!(!cache.still_holds("example.test/Dep"));
        assert!(cache.still_holds("example.test/absent"));
    }

    #[test]
    fn checksums_that_contradict_each_other_prove_nothing() {
        let cache = tempfile::tempdir().unwrap();
        install_module(cache.path());
        let mut contradicting = checksums();
        contradicting.source.insert(MANIFEST_SUM.to_owned());
        let state = state(cache.path(), &contradicting);
        assert_eq!(state.source, CachedPart::Found(SOURCE_SUM.to_owned()));
        assert!(!state.is_proved(&contradicting));
    }

    #[test]
    fn a_name_that_leaves_the_cache_has_no_place_in_it() {
        for name in [
            "../dep", "/dep", "a//b", "a/./b", "a/.git", "a\\b", "c:a", "a!b", "é",
        ] {
            assert_eq!(escape(name), None, "{name}");
        }
        assert_eq!(
            escape("example.test/A-b/v2").as_deref(),
            Some("example.test/!a-b/v2")
        );
    }

    #[test]
    fn the_module_cache_is_the_one_the_worker_uses() {
        let outside = tempfile::tempdir().unwrap();
        let outside = outside.path().canonicalize().unwrap();
        let root = outside.join("root");
        for directory in ["root/mod", "cache", "path/pkg/mod", "home/go/pkg/mod"] {
            fs::create_dir_all(outside.join(directory)).unwrap();
        }
        let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let found = |variables: &[(&str, PathBuf)]| {
            module_cache_of(&root, |key| {
                variables
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, path)| path.clone())
            })
        };
        let path = ("GOPATH", outside.join("path"));
        let home = (home, outside.join("home"));
        assert_eq!(
            found(&[("GOMODCACHE", outside.join("cache")), path.clone()]),
            Some(outside.join("cache"))
        );
        for unusable in [root.join("mod"), outside.join("missing"), "cache".into()] {
            assert_eq!(
                found(&[("GOMODCACHE", unusable), path.clone(), home.clone()]),
                Some(outside.join("path/pkg/mod"))
            );
        }
        assert_eq!(
            found(std::slice::from_ref(&home)),
            Some(outside.join("home/go/pkg/mod"))
        );
        assert_eq!(found(&[("GOPATH", outside.join("cache")), home]), None);
        assert_eq!(found(&[]), None);
    }

    #[test]
    fn base64_pads_every_length() {
        let encoded = [&b""[..], b"f", b"fo", b"foo", b"foobar"].map(base64);
        assert_eq!(encoded, ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYmFy"]);
    }
}
