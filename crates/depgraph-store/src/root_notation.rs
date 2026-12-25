//! Notations under which one repository root may have been recorded.
//!
//! Every notation is derived from the canonical root the caller already
//! trusts. A recorded root is only ever compared as text: resolving it would
//! follow whatever the path points to today and could hand the history of one
//! directory to another.

use std::path::Path;

use anyhow::{Context, Result};

struct Notation {
    root: String,
    /// `root` with every component replaced by its Windows 8.3 short name,
    /// where the filesystem has one.
    short: Option<String>,
}

pub(crate) struct RootNotations(Vec<Notation>);

impl RootNotations {
    pub(crate) fn of(canonical_root: &Path) -> Result<Self> {
        let root = canonical_root
            .to_str()
            .context("repository root is not UTF-8")?;
        let names_root = |path: &str| {
            Path::new(path)
                .canonicalize()
                .is_ok_and(|path| path == canonical_root)
        };
        Ok(Self::derive(
            root,
            short_path(canonical_root),
            system_alias,
            names_root,
        ))
    }

    /// `names_root` が認めた表記だけを使う。
    fn derive(
        root: &str,
        short: Option<String>,
        alias: impl Fn(&str) -> Option<String>,
        names_root: impl Fn(&str) -> bool,
    ) -> Self {
        // 短縮名がなければ OS は元のパスを返す。追加の表記にはならない。
        let short = short.filter(|short| short != root && names_root(short));
        let short_alias = short.as_deref().and_then(&alias);
        let mut notations = vec![Notation {
            root: root.to_owned(),
            short,
        }];
        // 旧 Store には OS の別表記で保存された root もある。
        notations.extend(
            alias(root)
                .filter(|alias| names_root(alias))
                .map(|root| Notation {
                    root,
                    short: short_alias,
                }),
        );
        Self(notations)
    }

    pub(crate) fn roots(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|notation| notation.root.as_str())
    }

    /// 短縮名は成分ごとに混在でき、`roots` では列挙しきれない。
    pub(crate) fn has_short_names(&self) -> bool {
        self.0.iter().any(|notation| notation.short.is_some())
    }

    pub(crate) fn matches(&self, recorded: &str) -> bool {
        self.0.iter().any(|notation| {
            notation.root == recorded
                || notation
                    .short
                    .as_deref()
                    .is_some_and(|short| mixes_components(&notation.root, short, recorded))
        })
    }
}

/// `recorded` の各成分が、同じ位置の長い名前か短縮名のどちらかなら一致とする。
fn mixes_components(long: &str, short: &str, recorded: &str) -> bool {
    let components = |path: &str| path.split('\\').map(str::to_owned).collect::<Vec<_>>();
    let (long, short, recorded) = (components(long), components(short), components(recorded));
    long.len() == short.len()
        && long.len() == recorded.len()
        && recorded
            .iter()
            .zip(long.iter().zip(&short))
            .all(|(recorded, (long, short))| recorded == long || recorded == short)
}

fn system_alias(root: &str) -> Option<String> {
    if cfg!(target_os = "macos") {
        root.strip_prefix("/private/")
            .map(|rest| format!("/{rest}"))
    } else if cfg!(windows) {
        without_verbatim_prefix(root)
    } else {
        None
    }
}

fn without_verbatim_prefix(root: &str) -> Option<String> {
    root.strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| root.strip_prefix(r"\\?\").map(str::to_owned))
}

#[cfg(windows)]
fn short_path(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    let long = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut short = vec![0_u16; long.len()];
    // 短縮名のほうが長くなることもある。足りなければ必要な長さが返る。
    for _ in 0..2 {
        let capacity = u32::try_from(short.len()).ok()?;
        // SAFETY: `long` is NUL-terminated, and `short` is writable for exactly
        // `capacity` UTF-16 units. Both buffers outlive the call.
        let length = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), capacity) };
        let length = usize::try_from(length).ok()?;
        if length == 0 {
            return None;
        }
        if length < short.len() {
            return String::from_utf16(&short[..length]).ok();
        }
        short.resize(length, 0);
    }
    None
}

#[cfg(not(windows))]
fn short_path(_path: &Path) -> Option<String> {
    None
}

#[cfg(test)]
impl RootNotations {
    /// Windows の正規 root と、OS が返した短縮名から作る。
    pub(crate) fn windows(root: &str, short: Option<&str>) -> Self {
        Self::derive(
            root,
            short.map(str::to_owned),
            without_verbatim_prefix,
            |_| true,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_match_per_component_and_only_in_their_own_position() {
        let notations = RootNotations::windows(
            r"\\?\C:\Users\runneradmin\long repository",
            Some(r"\\?\C:\Users\RUNNER~1\LONGRE~1"),
        );
        assert!(notations.has_short_names());
        for (recorded, expected) in [
            (r"\\?\C:\Users\runneradmin\long repository", true),
            (r"C:\Users\runneradmin\long repository", true),
            (r"C:\Users\RUNNER~1\LONGRE~1", true),
            (r"\\?\C:\Users\RUNNER~1\LONGRE~1", true),
            (r"C:\Users\RUNNER~1\long repository", true),
            (r"C:\Users\runneradmin\LONGRE~1", true),
            (r"C:\Users\RUNNER~2\long repository", false),
            (r"C:\Users\RUNNER~1\LONGRE~2", false),
            (r"C:\Users\LONGRE~1\RUNNER~1", false),
            (r"D:\Users\RUNNER~1\LONGRE~1", false),
            (r"C:\Users\RUNNER~1", false),
            (r"C:\Users\RUNNER~1\LONGRE~1\nested", false),
            (r"C:\Users\RUNNER~1\..\RUNNER~1\LONGRE~1", false),
            (r"Users\RUNNER~1\LONGRE~1", false),
            ("", false),
        ] {
            assert_eq!(notations.matches(recorded), expected, "{recorded}");
        }

        let share = RootNotations::windows(
            r"\\?\UNC\server\share\long repository",
            Some(r"\\?\UNC\server\share\LONGRE~1"),
        );
        assert!(share.matches(r"\\server\share\LONGRE~1"));
        assert!(share.matches(r"\\?\UNC\server\share\LONGRE~1"));
        assert!(!share.matches(r"\\other\share\LONGRE~1"));

        // 短縮名を持たないボリュームでは、推測した名前を受け入れない。
        let unnamed = RootNotations::windows(r"\\?\C:\Users\runneradmin", None);
        assert!(!unnamed.has_short_names());
        assert!(unnamed.matches(r"C:\Users\runneradmin"));
        assert!(!unnamed.matches(r"C:\Users\RUNNER~1"));
    }

    /// 短縮名がないボリュームでは、OS は渡したパスをそのまま返す。
    #[test]
    fn a_short_path_equal_to_the_root_adds_no_short_names() {
        for root in [r"\\?\D:\work\long repository", r"\\?\C:\work\repo"] {
            let notations = RootNotations::windows(root, Some(root));
            assert!(!notations.has_short_names(), "{root}");
            let alias = root.trim_start_matches(r"\\?\");
            assert_eq!(notations.roots().collect::<Vec<_>>(), [root, alias]);
            assert!(notations.matches(root), "{root}");
            assert!(notations.matches(alias), "{root}");
            assert!(!notations.matches(r"D:\work\LONGRE~1"), "{root}");
        }
    }

    #[test]
    fn derived_notations_always_name_the_canonical_root() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let notations = RootNotations::of(&root)?;
        let canonical = root.to_str().context("UTF-8")?;
        assert_eq!(notations.roots().next(), Some(canonical));
        assert!(notations.matches(canonical));
        for notation in notations.roots() {
            assert_eq!(Path::new(notation).canonicalize()?, root, "{notation}");
        }
        assert!(!RootNotations::of(&root.join("missing"))?.has_short_names());
        Ok(())
    }
}
