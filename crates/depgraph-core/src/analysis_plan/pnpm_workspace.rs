//! `packages` and `include` of pnpm-workspace.yaml. The Web worker applies the
//! same rules in `pnpm-workspace.ts` and `pnpm-workspace-include.ts`, and both
//! are tested with `fixtures/pnpm-workspace-packages-v1.json` and
//! `fixtures/pnpm-workspace-include-v1.json`.

use serde_json::Value;

use super::{REPOSITORY_ROOT, is_within, join_relative, parent_directory};

/// The `packages` of a workspace, or `None` when they could not all be read.
pub(super) struct PnpmPackages {
    pub(super) patterns: Option<Vec<String>>,
    /// The files of the repository that `include` lets define them.
    pub(super) included: Vec<String>,
}

/// `is_input` tells whether the repository has a file, and `read` gives its text.
pub(super) fn pnpm_packages(
    workspace_file: &str,
    source: &str,
    is_input: impl Fn(&str) -> bool,
    read: impl Fn(&str) -> Option<String>,
) -> PnpmPackages {
    let sources = pnpm_packages_sources(source);
    let included = sources
        .iter()
        .flatten()
        .map(|source| included_file(workspace_file, source).filter(|file| is_input(file)))
        .collect::<Vec<_>>();
    let workspace = parent_directory(workspace_file);
    let read_included = |file: &String| -> Option<Vec<String>> {
        let found = pnpm_workspace_packages(&read(file)?)?;
        let patterns = found.iter();
        Some(
            patterns
                .map(|pattern| pattern_of_workspace(workspace, file, pattern))
                .collect(),
        )
    };
    let own = pnpm_workspace_packages(source);
    // pnpm accepts no second file that defines them, so only a workspace
    // without its own depends on the others.
    let is_known = sources.is_some() || own.as_ref().is_some_and(|own| !own.is_empty());
    let lists = std::iter::once(own.filter(|_| is_known))
        .chain(
            included
                .iter()
                .map(|file| file.as_ref().and_then(read_included)),
        )
        .collect::<Option<Vec<_>>>();
    PnpmPackages {
        patterns: lists.and_then(only_list),
        // One without a readable list stays an input.
        included: included.into_iter().flatten().collect(),
    }
}

/// The list with patterns. pnpm accepts one file that defines `packages`.
fn only_list(mut lists: Vec<Vec<String>>) -> Option<Vec<String>> {
    lists.retain(|list| !list.is_empty());
    (lists.len() < 2).then(|| lists.pop().unwrap_or_default())
}

/// The path of an included file in the repository.
fn included_file(workspace_file: &str, source: &str) -> Option<String> {
    let is_file = (source.starts_with("./") || source.starts_with("../"))
        && (source.ends_with(".yaml") || source.ends_with(".yml"));
    is_file
        .then(|| join_relative(parent_directory(workspace_file), source))
        .flatten()
}

/// A pattern of an included file, which is relative to that file, as one of the
/// workspace.
fn pattern_of_workspace(workspace: &str, file: &str, pattern: &str) -> String {
    // `workspace_globs` applies no pattern that starts with `!!`, `!(`, or `/`.
    if pattern.starts_with("!!") || pattern.starts_with("!(") {
        return pattern.to_owned();
    }
    let (negation, mut rest) = pattern
        .strip_prefix('!')
        .map_or(("", pattern), |rest| ("!", rest));
    if rest.starts_with('/') {
        return pattern.to_owned();
    }
    let mut directory = Some(parent_directory(file).to_owned());
    while let Some((name, after)) = first_name(rest) {
        directory = directory.and_then(|directory| join_relative(&directory, name));
        rest = after.trim_start_matches('/');
    }
    let base = match directory.as_deref() {
        // `workspace_globs` applies no pattern that leaves the workspace.
        None => "..",
        Some(directory) if directory.contains(is_pattern_character) => "..",
        Some(directory) if directory == workspace => "",
        Some(directory) if workspace == REPOSITORY_ROOT => directory,
        Some(directory) if is_within(directory, workspace) => &directory[workspace.len() + 1..],
        Some(_) => "..",
    };
    let path = [base, rest]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    format!("{negation}{}", if path.is_empty() { "." } else { &path })
}

/// A directory at the start that is plain text, and what follows it.
fn first_name(path: &str) -> Option<(&str, &str)> {
    let end = path.find('/').unwrap_or(path.len());
    (end > 0 && !path[..end].contains(is_pattern_character)).then(|| path.split_at(end))
}

fn is_pattern_character(ch: char) -> bool {
    "*?[]{}()!\\".contains(ch)
}

/// The patterns of `packages`, or `None` when the file has a form that is not
/// read. Aliases, tags, and scalars on several lines must not widen the
/// workspace, so they are not read either.
pub(super) fn pnpm_workspace_packages(source: &str) -> Option<Vec<String>> {
    read_setting(source, "packages", read_value, string_list)
}

/// The sources in `include` that can define `packages`, or `None` when
/// `include` has a form that is not read.
fn pnpm_packages_sources(source: &str) -> Option<Vec<String>> {
    read_setting(source, "include", read_include, include_from_json)
}

/// Read one key at the top of the file. Both functions give `None` for a form
/// that is not read.
fn read_setting(
    source: &str,
    name: &str,
    from_text: impl Fn(&str) -> Option<Vec<String>>,
    from_json: impl Fn(&Value) -> Option<Vec<String>>,
) -> Option<Vec<String>> {
    // Other settings alone tell nothing about it, whatever their form is.
    let mut mentions = source
        .match_indices(name)
        .map(|(index, _)| &source[index + name.len()..]);
    let is_mentioned =
        mentions.any(|rest| !rest.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_'));
    let mut quotes = source.match_indices('"').map(|(index, _)| &source[index..]);
    if !is_mentioned && !quotes.any(|text| after_double_quoted_key(text, name).is_some()) {
        return Some(Vec::new());
    }
    let text = source.replace("\r\n", "\n").replace('\r', "\n");
    // A comment needs a space before it, except at the start of the file.
    let text = format!("\n{}", text.strip_prefix('\u{feff}').unwrap_or(&text));
    let mut content = skip_gap(&text);
    if let Some(rest) = content.strip_prefix("---")
        && rest.starts_with(is_yaml_space)
    {
        content = skip_gap(rest);
    }
    if content.starts_with('{') {
        let file = serde_json::from_str::<Value>(content).ok()?;
        return match file.get(name) {
            None | Some(Value::Null) => Some(Vec::new()),
            Some(value) => from_json(value),
        };
    }
    let start = &text[..text.len() - content.len()];
    if !content.is_empty() && start.ends_with([' ', '\t']) {
        return None;
    }
    let mut values = std::iter::once(content)
        .chain(line_starts(content))
        .filter_map(|line| after_key(line, name));
    let Some(value) = values.next() else {
        return (!content.lines().any(starts_unread_key)).then(Vec::new);
    };
    if values.next().is_some() {
        return None;
    }
    let next_key = line_starts(value).find(|text| is_next_key(text));
    from_text(&value[..value.len() - next_key.map_or(0, str::len)])
}

fn string_list(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| valid_pattern(item.as_str()?))
        .collect()
}

fn include_from_json(value: &Value) -> Option<Vec<String>> {
    let mut sources = Vec::new();
    for (source, settings) in value.as_object()? {
        if settings == "*" || string_list(settings)?.iter().any(|name| name == "packages") {
            sources.push(source.clone());
        }
    }
    Some(sources)
}

fn read_include(value: &str) -> Option<Vec<String>> {
    let entries = skip_value_start(value);
    let braces = entries.strip_prefix('{').map(skip_gap);
    let is_empty = braces.and_then(|rest| rest.strip_prefix('}')).map(skip_gap) == Some("");
    if is_empty || entries.is_empty() || is_null(entries) {
        return Some(Vec::new());
    }
    let start = &value[..value.len() - entries.len()];
    let indent = &start[start.rfind('\n')? + 1..];
    if !indent.chars().all(is_yaml_space) {
        return None;
    }
    let starts = line_starts(entries)
        .filter(|line| {
            line.strip_prefix(indent).is_some_and(|key| {
                !key.is_empty() && !is_item(key) && !key.starts_with([' ', '\t', '\n', '#', ']'])
            })
        })
        .map(|line| entries.len() - line.len())
        .collect::<Vec<_>>();
    let ends = starts.iter().copied().chain([entries.len()]);
    let mut sources = Vec::new();
    for (start, end) in std::iter::once(0).chain(starts.iter().copied()).zip(ends) {
        let entry = entries[start..end].trim_start_matches([' ', '\t']);
        let (source, settings) = read_include_key(entry)?;
        if is_every_setting(settings) || read_value(settings)?.iter().any(|name| name == "packages")
        {
            sources.push(source);
        }
    }
    Some(sources)
}

fn read_include_key(entry: &str) -> Option<(String, &str)> {
    let entry = skip_anchor(entry).map_or(entry, |rest| rest.trim_start_matches([' ', '\t']));
    let end = if entry.starts_with(['"', '\'']) {
        entry.len() - read_scalar(entry, false)?.1.len()
    } else {
        let mut colons = entry.match_indices(':').map(|(index, _)| index);
        let colon =
            colons.find(|index| entry[index + 1..].chars().next().is_none_or(is_yaml_space))?;
        entry[..colon].trim_end_matches([' ', '\t']).len()
    };
    let (source, rest) = read_scalar(&entry[..end], false)?;
    let settings = entry[end..]
        .trim_start_matches([' ', '\t'])
        .strip_prefix(':')?;
    let is_key = rest.is_empty() && (settings.is_empty() || settings.starts_with(is_yaml_space));
    is_key.then_some((source, settings))
}

/// Whether a source is delegated `'*'`.
fn is_every_setting(settings: &str) -> bool {
    let settings = skip_gap(settings);
    ["'*'", "\"*\""]
        .iter()
        .filter_map(|all| settings.strip_prefix(all))
        .any(|rest| {
            (rest.is_empty() || rest.starts_with(is_yaml_space)) && skip_gap(rest).is_empty()
        })
}

/// Keys such as `? packages`, `!!str packages`, `*alias`, `<<`, and those after
/// a `%YAML` line are not read.
fn starts_unread_key(line: &str) -> bool {
    line.starts_with(['?', '!', '&', '%', '*']) || line.starts_with("<<")
}

/// The text after the name in double quotes, where each letter can be an escape.
fn after_double_quoted_key<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    name.chars()
        .try_fold(text.strip_prefix('"')?, after_letter)?
        .strip_prefix('"')
}

fn after_letter(text: &str, letter: char) -> Option<&str> {
    let escaped = || {
        [("\\x", 2), ("\\u", 4), ("\\U", 8)]
            .iter()
            .find_map(|(escape, width)| {
                let (code, rest) = text.strip_prefix(escape)?.split_at_checked(*width)?;
                let is_letter = u32::from_str_radix(code, 16) == Ok(u32::from(letter));
                is_letter.then_some(rest)
            })
    };
    text.strip_prefix(letter).or_else(escaped)
}

/// The text from the start of each line after the first.
fn line_starts(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices('\n')
        .map(|(index, _)| &text[index + 1..])
        .filter(|rest| !rest.is_empty())
}

/// The text after the key, when a line starts with it.
fn after_key<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let single_quoted = || {
        line.strip_prefix('\'')?
            .strip_prefix(name)?
            .strip_prefix('\'')
    };
    let rest = line
        .strip_prefix(name)
        .or_else(single_quoted)
        .or_else(|| after_double_quoted_key(line, name))?;
    let rest = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    (rest.is_empty() || rest.starts_with(is_yaml_space)).then_some(rest)
}

/// Whether a line is no part of the value: a key or a document marker.
fn is_next_key(line: &str) -> bool {
    !is_item(line) && !line.starts_with(|ch: char| is_yaml_space(ch) || matches!(ch, '#' | ']'))
}

fn is_item(line: &str) -> bool {
    line.strip_prefix('-')
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(is_yaml_space))
}

/// The value without the space and the anchor before it.
fn skip_value_start(value: &str) -> &str {
    let value = skip_gap(value);
    skip_anchor(value).map_or(value, skip_gap)
}

fn is_null(value: &str) -> bool {
    ["null", "~"]
        .iter()
        .filter_map(|null| value.strip_prefix(null))
        .any(|rest| skip_gap(rest).is_empty())
}

fn read_value(value: &str) -> Option<Vec<String>> {
    let list = skip_value_start(value);
    if is_null(list) {
        return Some(Vec::new());
    }
    match list.strip_prefix('[') {
        Some(items) => read_flow_list(skip_gap(items)),
        None => read_block_list(list).filter(|patterns| is_aligned(value, patterns.len())),
    }
}

/// Whether the items start their own lines at one indent. A deeper `-`
/// continues the scalar above it, and one beside the key is an error.
fn is_aligned(value: &str, count: usize) -> bool {
    let indents = line_starts(value)
        .filter_map(|line| {
            let item = line.trim_start_matches([' ', '\t']);
            item.starts_with('-')
                .then(|| &line[..line.len() - item.len()])
        })
        .collect::<Vec<_>>();
    indents.len() == count && indents.windows(2).all(|pair| pair[0] == pair[1])
}

fn read_block_list(mut text: &str) -> Option<Vec<String>> {
    let mut patterns = Vec::new();
    while !text.is_empty() {
        let item = text.strip_prefix('-')?;
        if !item.starts_with([' ', '\t']) {
            return None;
        }
        let (pattern, rest) = read_scalar(item.trim_start_matches([' ', '\t']), false)?;
        patterns.push(pattern);
        let next = skip_gap(rest);
        if !next.is_empty() && !rest[..rest.len() - next.len()].contains('\n') {
            return None;
        }
        text = next;
    }
    Some(patterns)
}

/// Read what follows `[`.
fn read_flow_list(mut text: &str) -> Option<Vec<String>> {
    let mut patterns = Vec::new();
    loop {
        if let Some(rest) = text.strip_prefix(']') {
            return skip_gap(rest).is_empty().then_some(patterns);
        }
        let (pattern, rest) = read_scalar(text, true)?;
        patterns.push(pattern);
        text = skip_gap(rest);
        if let Some(rest) = text.strip_prefix(',') {
            text = skip_gap(rest);
        } else if !text.starts_with(']') {
            return None;
        }
    }
}

/// Skip spaces, line ends, and the comments after them.
fn skip_gap(mut text: &str) -> &str {
    loop {
        let trimmed = text.trim_start_matches(is_yaml_space);
        if trimmed.len() == text.len() || !trimmed.starts_with('#') {
            return trimmed;
        }
        text = trimmed.find('\n').map_or("", |end| &trimmed[end..]);
    }
}

/// The text after an anchor and the space that ends it.
fn skip_anchor(text: &str) -> Option<&str> {
    let name = text.strip_prefix('&')?;
    let end = name.find(|ch: char| is_yaml_space(ch) || is_flow_indicator(ch))?;
    (end > 0 && name[end..].starts_with(is_yaml_space)).then(|| &name[end..])
}

fn is_flow_indicator(ch: char) -> bool {
    matches!(ch, ',' | '[' | ']' | '{' | '}')
}

fn read_scalar(text: &str, is_flow: bool) -> Option<(String, &str)> {
    let text = skip_anchor(text).map_or(text, |rest| rest.trim_start_matches([' ', '\t']));
    let (value, end) = if text.starts_with('"') {
        let mut stream = serde_json::Deserializer::from_str(text).into_iter::<String>();
        (stream.next()?.ok()?, stream.byte_offset())
    } else if text.starts_with('\'') {
        let end = single_quoted_end(text)?;
        (text[1..end - 1].replace("''", "'"), end)
    } else {
        let end = plain_end(text, is_flow)?;
        if is_other_type(&text[..end]) {
            return None;
        }
        (text[..end].to_owned(), end)
    };
    Some((valid_pattern(&value)?, &text[end..]))
}

/// Of any length, because `workspace_globs` ignores a pattern that is too long
/// and keeps the others.
fn valid_pattern(value: &str) -> Option<String> {
    let is_valid = !value.is_empty() && !value.chars().any(char::is_control);
    is_valid.then(|| value.to_owned())
}

/// Whether pnpm reads a plain scalar as null, a boolean, a number, or a date.
/// It then rejects the file.
fn is_other_type(value: &str) -> bool {
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    matches!(
        value,
        "~" | "null" | "Null" | "NULL" | ".nan" | ".NaN" | ".NAN"
    ) || matches!(
        value,
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
    ) || matches!(unsigned, ".inf" | ".Inf" | ".INF")
        || is_radix_integer(unsigned)
        // pnpm reads `-.5` as a string.
        || (is_decimal(unsigned) && !(unsigned.starts_with('.') && unsigned != value))
        || is_timestamp(value)
}

fn is_radix_integer(text: &str) -> bool {
    [("0b", 2), ("0o", 8), ("0x", 16)]
        .iter()
        .filter_map(|(prefix, radix)| Some((text.strip_prefix(prefix)?, *radix)))
        .any(|(digits, radix)| !digits.is_empty() && is_finite_integer(digits, radix))
}

/// pnpm keeps a number that is too large as a string.
fn is_finite_integer(digits: &str, radix: u32) -> bool {
    digits
        .chars()
        .try_fold(0.0, |value, ch| {
            Some(value * f64::from(radix) + f64::from(ch.to_digit(radix)?))
        })
        .is_some_and(f64::is_finite)
}

fn is_decimal(text: &str) -> bool {
    text.starts_with(|ch: char| ch.is_ascii_digit() || ch == '.')
        && text.parse().is_ok_and(f64::is_finite)
}

/// `2024-01-01`, or a date with a time, whose month and day can have one digit.
fn is_timestamp(text: &str) -> bool {
    let is_date = text.len() == 10 && after_numbers(text, &[4, 2, 2], '-') == Some("");
    is_date || after_date_and_time(text) == Some("")
}

fn after_date_and_time(text: &str) -> Option<&str> {
    let date = after_digits(text, 4, 4)?.strip_prefix('-')?;
    let date = after_digits(date, 1, 2)?.strip_prefix('-')?;
    let separator = after_digits(date, 1, 2)?;
    let time = separator
        .strip_prefix(['T', 't'])
        .or_else(|| separator.strip_prefix([' ', '\t']))?
        .trim_start_matches(|ch| !separator.starts_with(['T', 't']) && matches!(ch, ' ' | '\t'));
    let minutes = after_digits(time, 1, 2)?.strip_prefix(':')?;
    let seconds = after_numbers(minutes, &[2, 2], ':')?;
    let zone = seconds
        .strip_prefix('.')
        .map_or(seconds, |rest| {
            rest.trim_start_matches(|ch: char| ch.is_ascii_digit())
        })
        .trim_start_matches([' ', '\t']);
    let Some(offset) = zone.strip_prefix(['+', '-']) else {
        return Some(zone.strip_prefix('Z').unwrap_or(zone));
    };
    let rest = after_digits(offset, 1, 2)?;
    rest.strip_prefix(':')
        .map_or(Some(rest), |minutes| after_digits(minutes, 2, 2))
}

/// The text after numbers of these widths with the separator between them.
fn after_numbers<'a>(text: &'a str, widths: &[usize], separator: char) -> Option<&'a str> {
    widths
        .iter()
        .enumerate()
        .try_fold(text, |text, (index, width)| {
            let number = if index == 0 {
                text
            } else {
                text.strip_prefix(separator)?
            };
            after_digits(number, *width, *width)
        })
}

fn after_digits(text: &str, min: usize, max: usize) -> Option<&str> {
    let count = text
        .bytes()
        .take(max)
        .take_while(u8::is_ascii_digit)
        .count();
    (count >= min).then(|| &text[count..])
}

fn single_quoted_end(text: &str) -> Option<usize> {
    let mut chars = text.char_indices().skip(1).peekable();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '\n' => return None,
            '\'' if chars.next_if(|(_, next)| *next == '\'').is_none() => return Some(index + 1),
            _ => {}
        }
    }
    None
}

/// Wide spaces are ordinary characters in YAML.
fn is_yaml_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n')
}

/// Whether a plain scalar can start here. An alias, a tag, and other
/// constructs start with an indicator.
fn starts_plain(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some('-' | '?' | ':') => chars.next().is_some_and(|next| !is_yaml_space(next)),
        Some(first) => !is_yaml_space(first) && !"#&*!|>'\"%@`,[]{}".contains(first),
        None => false,
    }
}

/// Where a plain scalar ends, without the spaces after it. `None` when it is
/// another construct or a key.
fn plain_end(text: &str, is_flow: bool) -> Option<usize> {
    if !starts_plain(text) {
        return None;
    }
    let mut end = 0;
    for (index, ch) in text.char_indices() {
        if ch == '\n' || (is_flow && is_flow_indicator(ch)) || (ch == '#' && end < index) {
            break;
        }
        if ch == ':' && text[index + 1..].chars().next().is_none_or(is_yaml_space) {
            return None;
        }
        if !is_yaml_space(ch) {
            end = index + ch.len_utf8();
        }
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{pattern_of_workspace, pnpm_packages_sources, pnpm_workspace_packages};

    fn assert_table(
        table: &str,
        field: &str,
        read: impl Fn(&str) -> Option<Vec<String>>,
    ) -> serde_json::Result<()> {
        let table: Vec<BTreeMap<String, serde_json::Value>> = serde_json::from_str(table)?;
        assert!(!table.is_empty());
        for case in &table {
            let source = case["source"].as_str().unwrap_or_default();
            let expected = serde_json::from_value::<Option<Vec<String>>>(case[field].clone())?;
            assert_eq!(read(source), expected, "{source:?}");
        }
        Ok(())
    }

    #[test]
    fn workspace_files_read_as_the_shared_table() -> serde_json::Result<()> {
        assert_table(
            include_str!("../../../../fixtures/pnpm-workspace-packages-v1.json"),
            "packages",
            pnpm_workspace_packages,
        )
    }

    #[test]
    fn includes_read_as_the_shared_table() -> serde_json::Result<()> {
        assert_table(
            include_str!("../../../../fixtures/pnpm-workspace-include-v1.json"),
            "sources",
            pnpm_packages_sources,
        )
    }

    #[test]
    fn a_pattern_is_relative_to_the_file_that_has_it() {
        for (workspace, file, pattern, expected) in [
            (".", "config/ws.yaml", "../packages/*", "packages/*"),
            (".", "config/ws.yaml", "!../packages/a", "!packages/a"),
            (".", "config/ws.yaml", "./tools/*", "config/tools/*"),
            (".", "config/ws.yaml", "..", "."),
            (".", "config/ws.yaml", "../../x", ".."),
            (".", "ws.yaml", "packages/*", "packages/*"),
            ("web", "web/config/ws.yaml", "../apps/*", "apps/*"),
            ("web", "config/ws.yaml", "../web/apps/*", "apps/*"),
            (".", "config/ws.yaml", "!!../a", "!!../a"),
            (".", "config/ws.yaml", "!(a|b)", "!(a|b)"),
            (".", "config/ws.yaml", "/a", "/a"),
            ("web", "config/ws.yaml", "../other/*", "../*"),
            (".", "!shared/ws.yaml", "./tools/*", "../*"),
            (".", "!shared/ws.yaml", "../tools/*", "tools/*"),
            (".", "config/ws.yaml", "local", "config/local"),
        ] {
            assert_eq!(
                pattern_of_workspace(workspace, file, pattern),
                expected,
                "{pattern}"
            );
        }
    }
}
