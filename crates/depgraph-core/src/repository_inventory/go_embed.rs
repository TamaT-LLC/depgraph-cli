//! `//go:embed` が参照するファイルだけを求める。
//!
//! Git の対象外のデータも Go のグラフに入るため、キャッシュキーと明示除外の両方で
//! 使う。展開の規則は Go ワーカーの `resolveEmbedPattern` に合わせる。`go list` は
//! 直接一致した隠しファイルも含むので、ここではその和集合を返す。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result, bail};

use super::{
    MAX_REPOSITORY_INVENTORY_BYTES, MAX_REPOSITORY_INVENTORY_FILES, SCAN_FILTER,
    has_invalid_inventory_chars,
};
use crate::cache::{FileStamp, RACY_STAMP_WINDOW, file_stamp_from_metadata};

const DIRECTIVE: &[u8] = b"//go:embed";
// どの上限も、超えたら途中までの結果を返さずエラーにする。
const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PATTERNS: usize = 100_000;
const MAX_PATTERN_BYTES: usize = 16 * 1024 * 1024;

/// 1 回のスキャンで読んだ内容を、ファイルのスタンプが同じ間だけ再利用する。
#[derive(Default)]
pub(crate) struct GoEmbedMemo {
    patterns: Mutex<HashMap<String, (FileStamp, Vec<String>)>>,
    digests: Mutex<HashMap<PathBuf, (FileStamp, String)>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EmbedInput {
    File,
    /// パターンに直接一致したディレクトリ。空でも `go list` の結果を変える。
    Directory,
    /// シンボリックリンクなど。ワーカーは読まないが `go list` はエラーにする。
    Other,
}

/// パッケージのディレクトリと、そこからの相対パターンの組。
#[derive(Default)]
pub(crate) struct EmbedDirectives {
    patterns: BTreeSet<(PathBuf, String)>,
    pattern_bytes: usize,
    source_bytes: u64,
}

pub(crate) struct EmbedMatches {
    /// 正規化済みのルートからの相対パス。
    pub(crate) inputs: BTreeMap<PathBuf, EmbedInput>,
    /// 展開したディレクトリに UTF-8 で表せない名前があった。Go とは一致の判定が
    /// 異なり得るため、キャッシュの再利用には使えない。
    pub(crate) unrepresentable: bool,
}

fn embeds_from(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    name.ends_with(".go") && !name.starts_with(['.', '_'])
}

/// 事前のハッシュ計算で読んだ内容を使い、同じソースの読み直しを避ける。
pub(crate) fn remember_source(relative: &str, stamp: Option<FileStamp>, source: &[u8]) {
    let Some(stamp) = stamp.filter(|_| embeds_from(relative)) else {
        return;
    };
    // スキャンの外では共有する範囲がないため、記録しない。
    let _ = SCAN_FILTER.try_with(|filter| {
        // 解析できない指示は記録しない。使う側が読み直してエラーにする。
        if let Ok(patterns) = embed_patterns(source)
            && let Ok(mut memo) = filter.go_embeds.patterns.lock()
        {
            memo.insert(relative.to_owned(), (stamp, patterns));
        }
    });
}

pub(crate) fn memoized_digest(
    path: &Path,
    stamp: Option<FileStamp>,
    compute: impl FnOnce() -> Result<String, ()>,
) -> Result<String, ()> {
    let Some(stamp) = stamp else {
        return compute();
    };
    let known = SCAN_FILTER
        .try_with(|filter| filter.go_embeds.digests.lock().ok()?.get(path).cloned())
        .ok()
        .flatten();
    if let Some((_, digest)) = known.filter(|(observed, _)| *observed == stamp) {
        return Ok(digest);
    }
    let digest = compute()?;
    let _ = SCAN_FILTER.try_with(|filter| {
        if let Ok(mut memo) = filter.go_embeds.digests.lock() {
            memo.insert(path.to_owned(), (stamp, digest.clone()));
        }
    });
    Ok(digest)
}

impl EmbedDirectives {
    /// ワーカーと同じく、シンボリックリンクのソースは読まない。
    pub(crate) fn read_source(&mut self, root: &Path, relative: &str) -> Result<()> {
        if !embeds_from(relative) {
            return Ok(());
        }
        let metadata = fs::symlink_metadata(root.join(relative))?;
        if !metadata.is_file() {
            return Ok(());
        }
        let stamp = file_stamp_from_metadata(&metadata, RACY_STAMP_WINDOW);
        let known = SCAN_FILTER
            .try_with(|filter| {
                let memo = filter.go_embeds.patterns.lock().ok()?;
                memo.get(relative)
                    .filter(|(observed, _)| Some(*observed) == stamp)
                    .map(|(_, patterns)| patterns.clone())
            })
            .ok()
            .flatten();
        if let Some(patterns) = known {
            return self.insert(relative, patterns);
        }
        self.source_bytes = self.source_bytes.saturating_add(metadata.len());
        if self.source_bytes > MAX_TOTAL_SOURCE_BYTES {
            bail!("go:embed sources exceed their closed byte limit");
        }
        // 読み取り中に増えても、上限より 1 バイト多く読んだ時点でエラーになる。
        let source = depgraph_protocol::read_bounded_repository_file(
            root,
            Path::new(relative),
            MAX_SOURCE_BYTES,
        )?;
        remember_source(relative, stamp, &source);
        self.add_source(relative, &source)
    }

    pub(crate) fn add_source(&mut self, relative: &str, source: &[u8]) -> Result<()> {
        if embeds_from(relative) {
            self.insert(relative, embed_patterns(source)?)?;
        }
        Ok(())
    }

    fn insert(&mut self, relative: &str, patterns: Vec<String>) -> Result<()> {
        let package = Path::new(relative).parent().unwrap_or(Path::new(""));
        for pattern in patterns {
            self.pattern_bytes += pattern.len() + package.as_os_str().len();
            self.patterns.insert((package.to_owned(), pattern));
            if self.patterns.len() > MAX_PATTERNS || self.pattern_bytes > MAX_PATTERN_BYTES {
                bail!("go:embed patterns exceed their closed limit");
            }
        }
        Ok(())
    }

    /// 正規化済みの `root` で、すべてのパターンを展開する。
    pub(crate) fn resolve(&self, root: &Path) -> Result<EmbedMatches> {
        let mut resolver = Resolver {
            root,
            inspected: 0,
            path_bytes: 0,
            matches: EmbedMatches {
                inputs: BTreeMap::new(),
                unrepresentable: false,
            },
        };
        for (package, pattern) in &self.patterns {
            resolver.pattern(package, pattern)?;
        }
        Ok(resolver.matches)
    }
}

/// ワーカーの一覧で表せる `/` 区切りのパス。表せない名前は除外を伝えられない。
pub(crate) fn inventory_name(path: &Path) -> Option<String> {
    let parts = path
        .components()
        .map(|part| part.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()?;
    let name = parts.join("/");
    (!name.is_empty() && !has_invalid_inventory_chars(&name)).then_some(name)
}

/// 解決済みのパスがルートの内側にあり、バージョン管理の内部状態ではないこと。
pub(crate) fn is_readable_target(root: &Path, canonical: &Path) -> bool {
    canonical.strip_prefix(root).is_ok_and(|relative| {
        !relative.components().any(|part| {
            part.as_os_str()
                .to_str()
                .is_some_and(is_version_control_name)
        })
    })
}

struct Resolver<'a> {
    root: &'a Path,
    inspected: usize,
    path_bytes: usize,
    matches: EmbedMatches,
}

impl Resolver<'_> {
    fn pattern(&mut self, package: &Path, pattern: &str) -> Result<()> {
        let (pattern, all) = match pattern.strip_prefix("all:") {
            Some(pattern) => (pattern, true),
            None => (pattern, false),
        };
        let Some(parts) = parse_pattern(pattern) else {
            return Ok(());
        };
        let mut matches = vec![package.to_owned()];
        for part in &parts {
            let mut next = Vec::new();
            for directory in matches {
                match part {
                    Part::Literal(name) => {
                        let path = directory.join(name);
                        if self.is_readable(&directory)
                            && fs::symlink_metadata(self.root.join(&path)).is_ok()
                        {
                            next.push(self.counted(path)?);
                        }
                    }
                    Part::Glob(tokens) => {
                        for (name, _) in self.entries(&directory)? {
                            if glob_matches(tokens, &name.chars().collect::<Vec<_>>()) {
                                next.push(self.counted(directory.join(name))?);
                            }
                        }
                    }
                }
            }
            matches = next;
        }
        for path in matches {
            let Ok(metadata) = fs::symlink_metadata(self.root.join(&path)) else {
                continue;
            };
            if metadata.is_dir() {
                self.matches
                    .inputs
                    .insert(path.clone(), EmbedInput::Directory);
                self.walk(path, all)?;
            } else if metadata.is_file() {
                self.matches.inputs.insert(path, EmbedInput::File);
            } else {
                self.matches.inputs.insert(path, EmbedInput::Other);
            }
        }
        Ok(())
    }

    fn walk(&mut self, directory: PathBuf, all: bool) -> Result<()> {
        let mut pending = vec![directory];
        while let Some(directory) = pending.pop() {
            for (name, kind) in self.entries(&directory)? {
                if !all && name.starts_with(['.', '_']) {
                    continue;
                }
                if kind.is_dir() {
                    pending.push(self.counted(directory.join(name))?);
                } else if kind.is_file() {
                    let path = self.counted(directory.join(name))?;
                    self.matches.inputs.insert(path, EmbedInput::File);
                }
            }
        }
        Ok(())
    }

    fn counted(&mut self, path: PathBuf) -> Result<PathBuf> {
        self.path_bytes += path.as_os_str().len() + 1;
        if self.path_bytes > MAX_REPOSITORY_INVENTORY_BYTES {
            bail!("go:embed expansion exceeds its closed byte limit");
        }
        Ok(path)
    }

    /// 名前を調べる前に、リンクを解決した先で境界を確かめる。
    fn is_readable(&self, directory: &Path) -> bool {
        self.root
            .join(directory)
            .canonicalize()
            .is_ok_and(|path| is_readable_target(self.root, &path))
    }

    /// 開けないディレクトリは、ワーカーと同じく一致なしとして扱う。
    fn entries(&mut self, directory: &Path) -> Result<Vec<(String, fs::FileType)>> {
        if !self.is_readable(directory) {
            return Ok(Vec::new());
        }
        let Ok(entries) = fs::read_dir(self.root.join(directory)) else {
            return Ok(Vec::new());
        };
        self.collect(entries.flatten().filter_map(|entry| {
            let kind = entry.file_type().ok()?;
            Some((entry.file_name(), kind))
        }))
    }

    fn collect(
        &mut self,
        entries: impl Iterator<Item = (OsString, fs::FileType)>,
    ) -> Result<Vec<(String, fs::FileType)>> {
        let mut found = Vec::new();
        for (name, kind) in entries {
            self.inspected += 1;
            if self.inspected > MAX_REPOSITORY_INVENTORY_FILES {
                bail!("go:embed expansion exceeds its closed entry-count limit");
            }
            match name.into_string() {
                Ok(name) if is_version_control_name(&name) => {}
                Ok(name) => found.push((name, kind)),
                Err(_) => self.matches.unrepresentable = true,
            }
        }
        Ok(found)
    }
}

// Go はこれらの名前を埋め込めない。Git の内部状態は読み取り範囲にも含めない。
// 大文字と小文字を区別しないファイルシステムでは `.GIT` も同じ場所を指す。
fn is_version_control_name(name: &str) -> bool {
    [".bzr", ".git", ".hg", ".svn"]
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// 行頭の `//go:embed` コメントが指すパターンを返す。文字列とブロックコメントの
/// 中は指示ではない。UTF-8 で表せないパターンと上限の超過はエラーにする。
fn embed_patterns(source: &[u8]) -> Result<Vec<String>> {
    let mut patterns = Vec::new();
    let mut bytes = 0;
    if !source
        .split(|byte| *byte == b'\n')
        .any(|line| skip_line_space(line).starts_with(DIRECTIVE))
    {
        return Ok(patterns);
    }
    for arguments in embed_comments(source) {
        let arguments =
            std::str::from_utf8(arguments).context("go:embed directive is not valid UTF-8")?;
        // 不正な行は、ワーカーと同じく 1 つも展開しない。
        let first = patterns.len();
        let mut rest = arguments.trim();
        while !rest.is_empty() {
            let Some((argument, remaining)) = next_argument(rest) else {
                patterns.truncate(first);
                break;
            };
            bytes += argument.len();
            if patterns.len() >= MAX_PATTERNS || bytes > MAX_PATTERN_BYTES {
                bail!("go:embed patterns exceed their closed limit");
            }
            patterns
                .push(String::from_utf8(argument).context("go:embed pattern is not valid UTF-8")?);
            rest = remaining.trim();
        }
    }
    Ok(patterns)
}

fn skip_line_space(line: &[u8]) -> &[u8] {
    let start = line
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t' | b'\r'))
        .unwrap_or(line.len());
    &line[start..]
}

/// Go の字句規則で文字列とコメントを読み飛ばし、行頭の指示の引数だけを返す。
/// 閉じていないリテラルの範囲も `go/scanner` と同じにする。
fn embed_comments(source: &[u8]) -> Vec<&[u8]> {
    let find = |from: usize, end: &[u8]| {
        source[from..]
            .windows(end.len())
            .position(|window| window == end)
            .map_or(source.len(), |offset| from + offset)
    };
    let mut comments = Vec::new();
    let mut line = 0;
    let mut index = 0;
    while index < source.len() {
        let start = index;
        index += 1;
        match source[start] {
            b'\n' => line = index,
            b'`' => {
                index = (find(index, b"`") + 1).min(source.len());
                line = start;
            }
            quote @ (b'"' | b'\'') => {
                while index < source.len() && source[index] != b'\n' {
                    let byte = source[index];
                    index += 1;
                    if byte == quote {
                        break;
                    }
                    if byte == b'\\'
                        && matches!(source.get(index), Some(next) if *next == b'\\' || *next == quote)
                    {
                        index += 1;
                    }
                }
            }
            b'/' if source.get(index) == Some(&b'*') => {
                index = (find(index + 1, b"*/") + 2).min(source.len());
                line = start;
            }
            b'/' if source.get(index) == Some(&b'/') => {
                index = find(index, b"\n");
                if skip_line_space(&source[line..start]).is_empty()
                    && let Some(arguments) = source[start..index].strip_prefix(DIRECTIVE)
                    && matches!(arguments.first(), None | Some(b' ' | b'\t' | b'\r'))
                {
                    comments.push(arguments);
                }
            }
            _ => {}
        }
    }
    comments
}

/// ワーカーの `splitDirectiveArguments` に対応し、最初の値と残りを返す。
fn next_argument(input: &str) -> Option<(Vec<u8>, &str)> {
    if let Some(raw) = input.strip_prefix('`') {
        let (argument, rest) = raw.split_once('`')?;
        return Some((argument.replace('\r', "").into_bytes(), rest));
    }
    if let Some(quoted) = input.strip_prefix('"') {
        return unquote(quoted);
    }
    let end = input.find([' ', '\t']).unwrap_or(input.len());
    Some((input.as_bytes()[..end].to_vec(), &input[end..]))
}

/// 開始の引用符より後を受け取り、Go の文字列リテラルの値と残りを返す。
fn unquote(input: &str) -> Option<(Vec<u8>, &str)> {
    let mut value = Vec::new();
    let mut chars = input.char_indices();
    while let Some((index, character)) = chars.next() {
        match character {
            '"' => return Some((value, &input[index + 1..])),
            '\\' => match chars.next()?.1 {
                'a' => value.push(0x07),
                'b' => value.push(0x08),
                'f' => value.push(0x0c),
                'n' => value.push(b'\n'),
                'r' => value.push(b'\r'),
                't' => value.push(b'\t'),
                'v' => value.push(0x0b),
                '\\' => value.push(b'\\'),
                '"' => value.push(b'"'),
                'x' => value.push(u8::try_from(digits(&mut chars, 0, 2, 16)?).ok()?),
                first @ '0'..='7' => {
                    let code = digits(&mut chars, first.to_digit(8)?, 2, 8)?;
                    value.push(u8::try_from(code).ok()?);
                }
                kind @ ('u' | 'U') => {
                    let count = if kind == 'u' { 4 } else { 8 };
                    let character = char::from_u32(digits(&mut chars, 0, count, 16)?)?;
                    value.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => return None,
            },
            _ => value.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    None
}

fn digits(
    chars: &mut std::str::CharIndices<'_>,
    initial: u32,
    count: usize,
    radix: u32,
) -> Option<u32> {
    (0..count).try_fold(initial, |value, _| {
        value
            .checked_mul(radix)?
            .checked_add(chars.next()?.1.to_digit(radix)?)
    })
}

#[derive(Debug, Eq, PartialEq)]
enum Part {
    Literal(String),
    Glob(Vec<Token>),
}

#[derive(Debug, Eq, PartialEq)]
enum Token {
    Any,
    One,
    Char(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Go の `filepath.Clean` と `path.Match` の文法で分解する。不正なパターンと、
/// パッケージの外を指すパターンは `None` にする。
fn parse_pattern(pattern: &str) -> Option<Vec<Part>> {
    if pattern.is_empty() || pattern.contains('\\') || Path::new(pattern).is_absolute() {
        return None;
    }
    let mut names = Vec::new();
    for name in pattern.split('/') {
        match name {
            "" | "." => {}
            ".." => {
                names.pop()?;
            }
            _ => names.push(name),
        }
    }
    names.into_iter().map(parse_part).collect()
}

fn parse_part(name: &str) -> Option<Part> {
    let mut components = Path::new(name).components();
    if is_version_control_name(name)
        || !matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        )
    {
        return None;
    }
    if !name.contains(['*', '?', '[']) {
        return Some(Part::Literal(name.to_owned()));
    }
    let mut chars = name.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(character) = chars.next() {
        tokens.push(match character {
            '*' => Token::Any,
            '?' => Token::One,
            '[' => {
                let negated = chars.next_if_eq(&'^').is_some();
                let mut ranges = Vec::new();
                while ranges.is_empty() || chars.next_if_eq(&']').is_none() {
                    let bound = |chars: &mut std::iter::Peekable<_>| {
                        chars.next().filter(|bound| !matches!(bound, '-' | ']'))
                    };
                    let low = bound(&mut chars)?;
                    let high = match chars.next_if_eq(&'-') {
                        Some(_) => bound(&mut chars)?,
                        None => low,
                    };
                    ranges.push((low, high));
                }
                Token::Class { negated, ranges }
            }
            other => Token::Char(other),
        });
    }
    Some(Part::Glob(tokens))
}

impl Token {
    fn accepts(&self, character: char) -> bool {
        match self {
            Self::Any | Self::One => true,
            Self::Char(expected) => *expected == character,
            Self::Class { negated, ranges } => {
                ranges
                    .iter()
                    .any(|(low, high)| (*low..=*high).contains(&character))
                    != *negated
            }
        }
    }
}

// 直前の `*` だけに戻る。`*` を並べたパターンでも照合の回数は積で収まる。
fn glob_matches(tokens: &[Token], name: &[char]) -> bool {
    let (mut token, mut index) = (0, 0);
    let mut star = None;
    while index < name.len() {
        match tokens.get(token) {
            Some(Token::Any) => {
                star = Some((token, index));
                token += 1;
            }
            Some(expected) if expected.accepts(name[index]) => {
                token += 1;
                index += 1;
            }
            _ => {
                let Some((position, consumed)) = star else {
                    return false;
                };
                star = Some((position, consumed + 1));
                token = position + 1;
                index = consumed + 1;
            }
        }
    }
    tokens[token..].iter().all(|token| *token == Token::Any)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, name: &str) -> Option<bool> {
        Some(match parse_part(pattern)? {
            Part::Literal(literal) => literal == name,
            Part::Glob(tokens) => glob_matches(&tokens, &name.chars().collect::<Vec<_>>()),
        })
    }

    #[test]
    fn directives_follow_go_argument_quoting() -> Result<()> {
        let source = b"package app\n//go:embed a.txt b/*.txt\r\n  //go:embed `raw name` \"caf\\u00e9\\x21\\041\"\n//go:embed \"open\n//go:embed ok \"bad\\q\"\n// go:embed spaced\n";
        assert_eq!(
            embed_patterns(source)?,
            ["a.txt", "b/*.txt", "raw name", "caf\u{e9}!!"]
        );
        assert!(embed_patterns(b"package app\n")?.is_empty());
        Ok(())
    }

    #[test]
    fn directives_are_line_comments_at_the_start_of_a_line() -> Result<()> {
        for (source, expected) in [
            ("//go:embed a", &["a"][..]),
            ("\t//go:embed a\r\n", &["a"]),
            ("x := `\n//go:embed no\n`\n//go:embed a", &["a"]),
            ("/*\n//go:embed no\n*/\n//go:embed a", &["a"]),
            // 文字列の中の引用符とコメント記号は、後続の範囲を変えない。
            ("x := \"`\"\n//go:embed a\ny := \"`\"", &["a"]),
            ("x := \"\\\"/*\"\n//go:embed a", &["a"]),
            ("x := '`'\n//go:embed a", &["a"]),
            ("x := '\\''; y := '\\\\'; z := '\"'\n//go:embed a", &["a"]),
            ("// `\n//go:embed a", &["a"]),
            ("// /*\n//go:embed a", &["a"]),
            // 閉じていない文字列は行末まで、raw string とブロックコメントは末尾まで続く。
            ("x := \"open\n//go:embed a", &["a"]),
            ("x := `open\n//go:embed no", &[]),
            ("/* open\n//go:embed no", &[]),
            ("x := 1 //go:embed no", &[]),
            ("/*\n*/ //go:embed no", &[]),
            ("`\n` //go:embed no", &[]),
            ("//go:embedded no", &[]),
            ("//go:embed", &[]),
        ] {
            assert_eq!(embed_patterns(source.as_bytes())?, expected, "{source}");
        }
        Ok(())
    }

    #[test]
    fn pattern_limits_apply_across_sources() -> Result<()> {
        let source = |count: usize| format!("//go:embed{}", " a".repeat(count));
        assert_eq!(
            embed_patterns(source(MAX_PATTERNS).as_bytes())?.len(),
            MAX_PATTERNS
        );
        assert!(embed_patterns(source(MAX_PATTERNS + 1).as_bytes()).is_err());
        let long = format!("//go:embed {}", "a".repeat(MAX_PATTERN_BYTES / 2));
        let mut directives = EmbedDirectives::default();
        directives.add_source("a/main.go", long.as_bytes())?;
        assert!(directives.add_source("b/main.go", long.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn names_outside_utf8_are_reported_instead_of_dropped() -> Result<()> {
        use std::os::unix::ffi::OsStringExt;

        // 非 UTF-8 名を作成できないファイルシステムでも、一覧した後の判定を検証する。
        let root = tempfile::tempdir()?;
        let kind = fs::metadata(root.path())?.file_type();
        let mut resolver = Resolver {
            root: root.path(),
            inspected: 0,
            path_bytes: 0,
            matches: EmbedMatches {
                inputs: BTreeMap::new(),
                unrepresentable: false,
            },
        };
        let names = resolver.collect([(OsString::from("a.txt"), kind)].into_iter())?;
        assert_eq!(names, [("a.txt".to_owned(), kind)]);
        assert!(!resolver.matches.unrepresentable);
        let invalid = OsString::from_vec(b"\xe3\x81.txt".to_vec());
        assert!(resolver.collect([(invalid, kind)].into_iter())?.is_empty());
        assert!(resolver.matches.unrepresentable);
        Ok(())
    }

    #[test]
    fn globs_follow_go_path_match() {
        for (pattern, name, expected) in [
            ("*.txt", "a.txt", Some(true)),
            ("*.txt", ".txt", Some(true)),
            ("*a*b", "xaab", Some(true)),
            ("*a*b", "xaac", Some(false)),
            ("a?c", "a\u{3042}c", Some(true)),
            ("[a-c]x", "bx", Some(true)),
            ("[^a-c]x", "bx", Some(false)),
            // Go では `!` は否定ではなく、`{}` も通常の文字になる。
            ("[!a]", "a", Some(true)),
            ("{a,b}*", "a", Some(false)),
            ("[a", "a", None),
            ("[]a]", "a", None),
            ("[a-]", "a", None),
        ] {
            assert_eq!(matches(pattern, name), expected, "{pattern} {name}");
        }
        for invalid in [
            "",
            "/a",
            "../a",
            "a/../../b",
            r"a\*",
            ".git/config",
            "x/.git",
        ] {
            assert_eq!(parse_pattern(invalid), None, "{invalid}");
        }
        assert_eq!(parse_pattern("./a//b/../c"), parse_pattern("a/c"));
    }

    #[test]
    fn expansion_keeps_hidden_file_and_version_control_rules() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        for path in [
            "app/data/a.txt",
            "app/data/.hidden",
            "app/data/_private/b.txt",
            "app/data/nested/.git/config",
            "app/data/nested/c.txt",
            "other/d.txt",
        ] {
            let path = root.join(path);
            fs::create_dir_all(path.parent().expect("fixture parent"))?;
            fs::write(path, "")?;
        }
        let files = |patterns: &str| -> Result<Vec<String>> {
            let mut directives = EmbedDirectives::default();
            directives.add_source("app/main.go", format!("//go:embed {patterns}").as_bytes())?;
            Ok(directives
                .resolve(&root)?
                .inputs
                .into_iter()
                .filter(|(_, kind)| *kind == EmbedInput::File)
                .map(|(path, _)| inventory_name(&path).expect("portable fixture"))
                .collect())
        };
        assert_eq!(files("data")?, ["app/data/a.txt", "app/data/nested/c.txt"]);
        assert_eq!(
            files("all:data")?,
            [
                "app/data/.hidden",
                "app/data/_private/b.txt",
                "app/data/a.txt",
                "app/data/nested/c.txt"
            ]
        );
        assert_eq!(files("data/.h*")?, ["app/data/.hidden"]);
        assert_eq!(files("data/_private")?, ["app/data/_private/b.txt"]);
        assert!(files("../other data/nested/.git/config missing/*.txt")?.is_empty());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn expansion_stays_inside_the_root() -> Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        let parent = temp.path().canonicalize()?;
        let root = parent.join("root");
        fs::create_dir_all(root.join("real"))?;
        fs::create_dir(parent.join("outside"))?;
        fs::write(root.join("real/a.txt"), "")?;
        fs::write(parent.join("outside/secret.txt"), "")?;
        symlink(parent.join("outside"), root.join("escape"))?;
        symlink(root.join("real"), root.join("inside"))?;
        symlink(
            parent.join("outside/secret.txt"),
            root.join("real/link.txt"),
        )?;
        let mut directives = EmbedDirectives::default();
        directives.add_source(
            "main.go",
            b"//go:embed escape/*.txt escape/secret.txt inside/*.txt real",
        )?;
        assert_eq!(
            directives.resolve(&root)?.inputs,
            BTreeMap::from([
                ("inside/a.txt".into(), EmbedInput::File),
                ("inside/link.txt".into(), EmbedInput::Other),
                ("real".into(), EmbedInput::Directory),
                ("real/a.txt".into(), EmbedInput::File),
            ])
        );
        Ok(())
    }
}
