//! Repository-confined, size-bounded, symlink-rejecting file reads shared by
//! the depgraph core and the contract extractors.

use std::{
    fmt,
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

#[cfg(windows)]
use std::fs::OpenOptions;

/// Why a bounded repository read was refused. `code` is the stable,
/// machine-readable reason; the message never echoes the requested path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundedReadError {
    pub code: &'static str,
    pub message: &'static str,
}

impl BoundedReadError {
    const fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BoundedReadError {}

/// Reads the text of a regular file below `root` like [`fs::read_to_string`],
/// where both paths are canonical. What it opens is below `root` even when a
/// directory was replaced by a symlink after `file` was resolved.
pub fn read_confined_text(root: &Path, file: &Path) -> io::Result<String> {
    let mut opened = open_confined(root, file)?;
    if !opened.metadata()?.is_file() {
        return Err(unconfined_path_error());
    }
    let mut text = String::new();
    opened.read_to_string(&mut text)?;
    Ok(text)
}

fn unconfined_path_error() -> io::Error {
    io::Error::other("the path does not lead to a regular file below the root")
}

pub fn read_bounded_repository_file(
    repository_root: &Path,
    file: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let max_bytes = u64::try_from(max_bytes).map_err(|_| {
        BoundedReadError::new(
            "query_file_size_or_type_invalid",
            "query file byte limit is invalid",
        )
    })?;
    let read_limit = max_bytes.checked_add(1).ok_or_else(|| {
        BoundedReadError::new(
            "query_file_size_or_type_invalid",
            "query file byte limit is invalid",
        )
    })?;
    let root = fs::canonicalize(repository_root).map_err(|_| {
        BoundedReadError::new(
            "query_file_repository_boundary_unavailable",
            "query file repository boundary is unavailable",
        )
    })?;
    let candidate = confined_candidate(repository_root, &root, file)?;
    reject_symlink_components(&root, &candidate)?;
    let canonical = fs::canonicalize(&candidate).map_err(|_| {
        BoundedReadError::new("query_file_unavailable", "query file is unavailable")
    })?;
    if !canonical.starts_with(&root) {
        return Err(BoundedReadError::new(
            "query_file_outside_repository",
            "query file is outside the repository boundary",
        ));
    }

    let path_before = fs::symlink_metadata(&candidate).map_err(|_| {
        BoundedReadError::new("query_file_unavailable", "query file is unavailable")
    })?;
    if path_before.file_type().is_symlink() || !path_before.file_type().is_file() {
        return Err(BoundedReadError::new(
            "query_file_not_regular",
            "query file must be a non-symlink regular file",
        ));
    }

    let mut opened = open_query_file(&root, &candidate)?;
    let before = opened.file.metadata().map_err(|_| {
        BoundedReadError::new(
            "query_file_metadata_unavailable",
            "query file metadata is unavailable",
        )
    })?;
    if !before.file_type().is_file() || before.len() > max_bytes {
        return Err(BoundedReadError::new(
            "query_file_size_or_type_invalid",
            "query file type or size is invalid",
        ));
    }
    if !same_file_identity(&path_before, &before) {
        return Err(BoundedReadError::new(
            "query_file_changed_during_open",
            "query file changed while it was opened",
        ));
    }

    let capacity = usize::try_from(before.len()).map_err(|_| {
        BoundedReadError::new(
            "query_file_size_or_type_invalid",
            "query file type or size is invalid",
        )
    })?;
    let mut bytes = Vec::with_capacity(capacity);
    opened
        .file
        .by_ref()
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            BoundedReadError::new(
                "query_file_read_failed",
                "query file could not be read safely",
            )
        })?;
    let after = opened.file.metadata().map_err(|_| {
        BoundedReadError::new(
            "query_file_metadata_unavailable",
            "query file metadata is unavailable",
        )
    })?;
    let path_after = fs::symlink_metadata(&candidate).map_err(|_| {
        BoundedReadError::new(
            "query_file_changed_during_read",
            "query file changed while it was read",
        )
    })?;
    if !bounded_file_snapshot_is_stable(&before, &after, &path_after, bytes.len(), max_bytes) {
        return Err(BoundedReadError::new(
            "query_file_changed_during_read",
            "query file changed while it was read",
        ));
    }

    Ok(bytes)
}

fn confined_candidate(
    requested_root: &Path,
    canonical_root: &Path,
    query_file: &Path,
) -> Result<PathBuf, BoundedReadError> {
    if query_file
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(BoundedReadError::new(
            "query_file_parent_traversal",
            "query file path contains parent traversal",
        ));
    }
    let candidate = if query_file.is_absolute() {
        query_file
            .strip_prefix(requested_root)
            .map(|relative| canonical_root.join(relative))
            .unwrap_or_else(|_| query_file.to_path_buf())
    } else {
        canonical_root.join(query_file)
    };
    if !candidate.starts_with(canonical_root) {
        return Err(BoundedReadError::new(
            "query_file_outside_repository",
            "query file is outside the repository boundary",
        ));
    }
    Ok(candidate)
}

fn reject_symlink_components(root: &Path, candidate: &Path) -> Result<(), BoundedReadError> {
    let relative = candidate.strip_prefix(root).map_err(|_| {
        BoundedReadError::new(
            "query_file_outside_repository",
            "query file is outside the repository boundary",
        )
    })?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(name) => current.push(name),
            Component::CurDir => continue,
            _ => {
                return Err(BoundedReadError::new(
                    "query_file_path_invalid",
                    "query file path is invalid",
                ));
            }
        }
        let metadata = fs::symlink_metadata(&current).map_err(|_| {
            BoundedReadError::new("query_file_unavailable", "query file is unavailable")
        })?;
        if metadata.file_type().is_symlink() {
            return Err(BoundedReadError::new(
                "query_file_symlink_rejected",
                "query file path contains a symlink",
            ));
        }
    }
    Ok(())
}

struct OpenedQueryFile {
    file: File,
    #[cfg(windows)]
    _parent_directories: Vec<File>,
}

#[cfg(not(windows))]
fn open_query_file(root: &Path, path: &Path) -> Result<OpenedQueryFile, BoundedReadError> {
    open_confined(root, path)
        .map(|file| OpenedQueryFile { file })
        .map_err(|_| query_file_open_error())
}

/// Opens the directories from `root` on one below the other, without following
/// a symlink.
#[cfg(unix)]
fn open_confined(root: &Path, path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    // Entering a directory does not take the permission to list it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const DIRECTORY: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
    #[cfg(target_vendor = "apple")]
    const DIRECTORY: libc::c_int = libc::O_SEARCH | libc::O_DIRECTORY;
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    const DIRECTORY: libc::c_int = libc::O_DIRECTORY;

    let relative = path.strip_prefix(root).map_err(io::Error::other)?;
    let names = relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err(unconfined_path_error()),
        })
        .collect::<io::Result<Vec<_>>>()?;
    let (file, directories) = names.split_last().ok_or_else(unconfined_path_error)?;
    let root_directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?;
    if !same_file_identity(&fs::metadata(root)?, &root_directory.metadata()?) {
        return Err(unconfined_path_error());
    }
    let parent = directories
        .iter()
        .try_fold(root_directory, |parent, name| {
            open_entry(&parent, name, DIRECTORY)
        })?;
    open_regular_file(&parent, file)
}

/// Opens an entry of a directory if it is a regular file. What else replaced
/// the file since it was checked is not opened where there is a `/proc`, as that
/// can wait for a writer or start a device.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_regular_file(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    use std::os::fd::AsRawFd as _;

    // This only names the entry. The system opens that same one later.
    let entry = open_entry(parent, name, libc::O_PATH)?;
    let named = entry.metadata()?;
    if !named.is_file() {
        return Err(unconfined_path_error());
    }
    let opened = File::open(format!("/proc/self/fd/{}", entry.as_raw_fd()));
    match opened.and_then(|file| Ok((file.metadata()?, file))) {
        Ok((metadata, file)) if same_file_identity(&named, &metadata) => Ok(file),
        // There may be no `/proc`, or none that this process may use.
        _ => open_without_waiting(parent, name),
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn open_regular_file(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    open_without_waiting(parent, name)
}

/// Opens an entry of a directory if it is a regular file. What else it is gets
/// opened too, but without waiting for a writer.
#[cfg(unix)]
fn open_without_waiting(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    use std::os::fd::AsRawFd as _;

    let file = open_entry(parent, name, libc::O_NONBLOCK | libc::O_NOCTTY)?;
    if !file.metadata()?.is_file() {
        return Err(unconfined_path_error());
    }
    // Reading has to wait as usual.
    // SAFETY: file remains open for the call, which sets no other flag.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Opens an entry of a directory for reading, unless it is a symlink. With
/// `O_PATH` alone it only names the entry, which can be a symlink then.
#[cfg(unix)]
fn open_entry(parent: &File, name: &std::ffi::OsStr, flags: libc::c_int) -> io::Result<File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd as _, FromRawFd as _},
            unix::ffi::OsStrExt as _,
        },
    };

    let name = CString::new(name.as_bytes())?;
    let flags = flags | libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    loop {
        // SAFETY: parent remains open for the call, name is NUL-terminated,
        // and openat returns a new owned descriptor on success.
        let descriptor = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if descriptor >= 0 {
            // SAFETY: descriptor was returned uniquely by libc::openat above.
            return Ok(unsafe { File::from_raw_fd(descriptor) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Opens the file as the standard library does, and asks the system where it is.
#[cfg(windows)]
fn open_confined(root: &Path, path: &Path) -> io::Result<File> {
    use std::{
        ffi::OsString,
        os::windows::{ffi::OsStringExt as _, io::AsRawHandle as _},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    // The longest path that Windows has.
    const PATH_UNITS: u32 = 32_768;

    let file = File::open(path)?;
    let mut place = vec![0_u16; PATH_UNITS as usize];
    // SAFETY: file remains open for the call, and place has room for as many
    // units as the call is told.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            place.as_mut_ptr(),
            PATH_UNITS,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let place = place.get(..length as usize).map(OsString::from_wide);
    if place.is_none_or(|place| !Path::new(&place).starts_with(root)) {
        return Err(unconfined_path_error());
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_confined(root: &Path, path: &Path) -> io::Result<File> {
    let canonical = fs::canonicalize(path)?;
    if !canonical.starts_with(root) {
        return Err(unconfined_path_error());
    }
    File::open(canonical)
}

#[cfg(windows)]
fn open_query_file(root: &Path, path: &Path) -> Result<OpenedQueryFile, BoundedReadError> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let relative = path.strip_prefix(root).map_err(|_| {
        BoundedReadError::new(
            "query_file_outside_repository",
            "query file is outside the repository boundary",
        )
    })?;
    let names = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            Component::CurDir => None,
            _ => None,
        })
        .collect::<Vec<_>>();
    if names.is_empty() || names.len() != relative.components().count() {
        return Err(query_file_open_error());
    }

    let mut parent_directories = Vec::with_capacity(names.len());
    let mut current = root.to_path_buf();
    let root_directory = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&current)
        .map_err(|_| query_file_open_error())?;
    let root_metadata = root_directory
        .metadata()
        .map_err(|_| query_file_open_error())?;
    if root_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !root_metadata.is_dir()
    {
        return Err(query_file_open_error());
    }
    // Excluding FILE_SHARE_DELETE pins the repository root while descendants
    // are inspected and the final file is opened.
    parent_directories.push(root_directory);
    for name in &names[..names.len() - 1] {
        current.push(name);
        let directory = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&current)
            .map_err(|_| query_file_open_error())?;
        let metadata = directory.metadata().map_err(|_| query_file_open_error())?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_dir() {
            return Err(query_file_open_error());
        }
        // Excluding FILE_SHARE_DELETE pins every opened ancestor against
        // rename or replacement until the final file has been opened.
        parent_directories.push(directory);
    }

    let file = OpenOptions::new()
        .read(true)
        .write(false)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| query_file_open_error())?;
    let metadata = file.metadata().map_err(|_| query_file_open_error())?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(query_file_open_error());
    }
    Ok(OpenedQueryFile {
        file,
        _parent_directories: parent_directories,
    })
}

fn query_file_open_error() -> BoundedReadError {
    BoundedReadError::new(
        "query_file_open_failed",
        "query file could not be opened safely",
    )
}

fn metadata_modified(metadata: &Metadata) -> Option<std::time::SystemTime> {
    metadata.modified().ok()
}

fn bounded_file_snapshot_is_stable(
    before: &Metadata,
    after: &Metadata,
    path_after: &Metadata,
    bytes_read: usize,
    max_bytes: u64,
) -> bool {
    u64::try_from(bytes_read).is_ok_and(|bytes_read| {
        bytes_read <= max_bytes
            && before.len() == after.len()
            && bytes_read == after.len()
            && same_file_identity(before, after)
            && same_file_identity(after, path_after)
            && metadata_modified(before) == metadata_modified(after)
    })
}

#[cfg(unix)]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(windows)]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;

    // Rust 1.93 does not expose by-handle volume serial and file index
    // accessors on stable. Replacement is already prevented by the
    // non-delete-shared root/parent handles and the non-write/delete-shared
    // final handle, so this baseline-stable metadata comparison corroborates
    // the read snapshot without relying on a newer standard library.
    left.file_attributes() == right.file_attributes()
        && left.creation_time() == right.creation_time()
        && left.last_write_time() == right.last_write_time()
        && left.file_size() == right.file_size()
}

#[cfg(not(any(unix, windows)))]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len() && metadata_modified(left) == metadata_modified(right)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use super::{
        bounded_file_snapshot_is_stable, read_bounded_repository_file, read_confined_text,
    };
    #[cfg(unix)]
    use super::{open_confined, open_without_waiting, unconfined_path_error};

    const MAX_TEST_BYTES: u64 = 64 * 1024;

    #[test]
    fn confined_text_is_what_the_standard_library_reads() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("a/b")).unwrap();
        let file = root.join("a/b/text.rs");
        fs::write(&file, "fn text() {}\n").unwrap();
        assert_eq!(read_confined_text(&root, &file).unwrap(), "fn text() {}\n");
        fs::write(&file, [0xff, 0xfe]).unwrap();
        for unreadable in [file, root.join("a/b/missing.rs")] {
            let error = read_confined_text(&root, &unreadable).unwrap_err();
            let expected = fs::read_to_string(&unreadable).unwrap_err();
            assert_eq!(error.kind(), expected.kind());
            assert_eq!(error.to_string(), expected.to_string());
        }
        for refused in [root.join("a/b"), root.clone(), root.join("../outside.rs")] {
            assert!(read_confined_text(&root, &refused).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn confined_text_is_not_read_through_a_replaced_directory() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap().join("root");
        let outside = directory.path().join("outside");
        fs::create_dir_all(root.join("src/nested")).unwrap();
        fs::create_dir_all(outside.join("nested")).unwrap();
        fs::write(root.join("src/nested/lib.rs"), "inside").unwrap();
        fs::write(outside.join("nested/lib.rs"), "outside").unwrap();
        let file = root.join("src/nested/lib.rs").canonicalize().unwrap();
        assert_eq!(read_confined_text(&root, &file).unwrap(), "inside");

        fs::rename(root.join("src"), root.join("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("src")).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "outside");
        assert!(read_confined_text(&root, &file).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn what_replaced_a_regular_file_is_refused_without_waiting() {
        use std::{
            ffi::{CString, OsStr},
            os::{fd::AsRawFd as _, unix::ffi::OsStrExt as _},
            sync::mpsc,
            time::Duration,
        };

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let pipe = CString::new(root.join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: pipe is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        fs::create_dir(root.join("directory")).unwrap();
        fs::write(root.join("text"), "text").unwrap();
        std::os::unix::fs::symlink("text", root.join("link")).unwrap();
        let devices = Path::new("/dev").canonicalize().unwrap();
        let refused = [(&root, "pipe"), (&root, "directory"), (&devices, "zero")];
        for (parent, name) in refused {
            let (sender, receiver) = mpsc::channel();
            let parent = parent.clone();
            std::thread::spawn(move || {
                let directory = fs::File::open(&parent).unwrap();
                let errors = [
                    open_confined(&parent, &parent.join(name)),
                    open_without_waiting(&directory, OsStr::new(name)),
                ];
                sender.send(errors.map(|opened| opened.unwrap_err().to_string()))
            });
            let errors = receiver.recv_timeout(Duration::from_secs(30)).unwrap();
            assert_eq!(
                errors,
                [(); 2].map(|()| unconfined_path_error().to_string())
            );
        }
        for refused in ["pipe/text", "link"] {
            assert!(read_confined_text(&root, &root.join(refused)).is_err());
        }

        let directory = fs::File::open(&root).unwrap();
        let mut file = open_without_waiting(&directory, OsStr::new("text")).unwrap();
        // SAFETY: file remains open for the call, which changes nothing.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        let mut text = String::new();
        std::io::Read::read_to_string(&mut file, &mut text).unwrap();
        assert_eq!(text, "text");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn confined_text_is_read_below_a_directory_that_cannot_be_listed() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let hidden = root.join("hidden");
        fs::create_dir(&hidden).unwrap();
        fs::write(hidden.join("lib.rs"), "text").unwrap();
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o100)).unwrap();
        let text = read_confined_text(&root, &hidden.join("lib.rs"));
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(text.unwrap(), "text");
    }

    #[test]
    fn snapshot_change_is_detected() {
        let first = tempfile::tempdir().unwrap();
        let file = first.path().join("race.depgraph");
        fs::write(&file, b"before").unwrap();
        let handle = fs::File::open(&file).unwrap();
        let before = handle.metadata().unwrap();
        handle
            .set_times(fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1),
            ))
            .unwrap();
        let after = handle.metadata().unwrap();
        assert!(!bounded_file_snapshot_is_stable(
            &before,
            &after,
            &after,
            after.len() as usize,
            MAX_TEST_BYTES,
        ));

        let replacement = first.path().join("replacement.depgraph");
        fs::write(&replacement, b"before").unwrap();
        let replacement_metadata = fs::metadata(&replacement).unwrap();
        assert!(!bounded_file_snapshot_is_stable(
            &after,
            &after,
            &replacement_metadata,
            after.len() as usize,
            MAX_TEST_BYTES,
        ));

        let growing = first.path().join("growing.depgraph");
        fs::write(&growing, b"before").unwrap();
        let handle = fs::File::open(&growing).unwrap();
        let before_growth = handle.metadata().unwrap();
        let mut append = fs::OpenOptions::new().append(true).open(&growing).unwrap();
        std::io::Write::write_all(&mut append, b"-after").unwrap();
        let after_growth = handle.metadata().unwrap();
        let path_after_growth = fs::metadata(&growing).unwrap();
        assert!(!bounded_file_snapshot_is_stable(
            &before_growth,
            &after_growth,
            &path_after_growth,
            before_growth.len() as usize,
            MAX_TEST_BYTES,
        ));
    }

    #[test]
    fn repository_file_reader_enforces_the_caller_byte_limit() {
        let repository = tempfile::tempdir().unwrap();
        let file = repository.path().join("bounded.bin");
        fs::write(&file, b"12345").unwrap();
        assert_eq!(
            read_bounded_repository_file(repository.path(), Path::new("bounded.bin"), 4)
                .unwrap_err()
                .code,
            "query_file_size_or_type_invalid"
        );
        assert_eq!(
            read_bounded_repository_file(repository.path(), Path::new("bounded.bin"), 5).unwrap(),
            b"12345"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_file_reader_rejects_swapped_parent_symlinks() {
        use std::os::unix::fs::symlink;

        let repository = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("outside.depgraph"), b"outside").unwrap();
        symlink(outside.path(), repository.path().join("swapped-parent")).unwrap();
        assert!(
            super::open_query_file(
                repository.path(),
                &repository.path().join("swapped-parent/outside.depgraph")
            )
            .is_err()
        );
    }
}
