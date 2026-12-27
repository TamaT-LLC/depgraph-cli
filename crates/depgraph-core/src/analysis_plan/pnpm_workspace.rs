//! The `packages` list of pnpm-workspace.yaml. The Web worker applies the same
//! rules in `pnpm-workspace.ts`, and both are tested with
//! `fixtures/pnpm-workspace-packages-v1.json`.

use serde_json::Value;

/// The patterns of `packages`, or `None` when the file has a form that is not
/// read. Aliases, tags, and scalars on several lines must not widen the
/// workspace, so they are not read either.
pub(super) fn pnpm_workspace_packages(source: &str) -> Option<Vec<String>> {
    // Settings alone declare no packages, whatever their form is.
    if !source.contains("packages") && !has_character_escape(source) {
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
        return read_json(content);
    }
    let start = &text[..text.len() - content.len()];
    if !content.is_empty() && start.ends_with([' ', '\t']) {
        return None;
    }
    read_block_mapping(content)
}

fn read_json(content: &str) -> Option<Vec<String>> {
    let value = serde_json::from_str::<Value>(content).ok()?;
    let packages = value.get("packages").unwrap_or(&Value::Null);
    if packages.is_null() {
        return Some(Vec::new());
    }
    packages
        .as_array()?
        .iter()
        .map(|pattern| valid_pattern(pattern.as_str()?))
        .collect()
}

fn read_block_mapping(content: &str) -> Option<Vec<String>> {
    let mut values = std::iter::once(content)
        .chain(line_starts(content))
        .filter_map(after_packages_key);
    let Some(value) = values.next() else {
        return (!content.lines().any(starts_unread_key)).then(Vec::new);
    };
    if values.next().is_some() {
        return None;
    }
    let next_key = line_starts(value).find(|text| is_next_key(text));
    read_value(&value[..value.len() - next_key.map_or(0, str::len)])
}

/// Keys such as `? packages`, `!!str packages`, `*alias`, `<<`, `"pack\u0061ges"`,
/// and those after a `%YAML` line are not read.
fn starts_unread_key(line: &str) -> bool {
    line.starts_with(['?', '!', '&', '%', '*'])
        || line.starts_with("<<")
        || (line.starts_with('"') && has_character_escape(line))
}

/// Whether the text can spell a letter by its code.
fn has_character_escape(text: &str) -> bool {
    ["\\x", "\\u", "\\U"]
        .iter()
        .any(|escape| text.contains(escape))
}

/// The text from the start of each line after the first.
fn line_starts(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices('\n')
        .map(|(index, _)| &text[index + 1..])
        .filter(|rest| !rest.is_empty())
}

/// The text after the key, when a line starts with it.
fn after_packages_key(line: &str) -> Option<&str> {
    let rest = ["packages", "\"packages\"", "'packages'"]
        .iter()
        .find_map(|key| line.strip_prefix(key))?;
    let rest = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    (rest.is_empty() || rest.starts_with(is_yaml_space)).then_some(rest)
}

/// Whether a line is no part of the value: a key or a document marker.
fn is_next_key(line: &str) -> bool {
    let is_item = line
        .strip_prefix('-')
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(is_yaml_space));
    !is_item && !line.starts_with(|ch: char| is_yaml_space(ch) || matches!(ch, '#' | ']'))
}

fn read_value(value: &str) -> Option<Vec<String>> {
    let mut list = skip_gap(value);
    if let Some(rest) = skip_anchor(list) {
        list = skip_gap(rest);
    }
    let is_null = ["null", "~"]
        .iter()
        .filter_map(|null| list.strip_prefix(null))
        .any(|rest| skip_gap(rest).is_empty());
    if is_null {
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
        .any(|(digits, radix)| !digits.is_empty() && digits.chars().all(|ch| ch.is_digit(radix)))
}

fn is_decimal(text: &str) -> bool {
    text.starts_with(|ch: char| ch.is_ascii_digit() || ch == '.') && text.parse::<f64>().is_ok()
}

/// `2024-01-01`, which a time can follow.
fn is_timestamp(text: &str) -> bool {
    let Some((date, time)) = text.split_at_checked(10) else {
        return false;
    };
    let is_time_start = |time: &str| {
        let time = time
            .strip_prefix(['T', 't'])
            .unwrap_or_else(|| time.trim_start_matches([' ', '\t']));
        has_shape(time, "0:00:00") || has_shape(time, "00:00:00")
    };
    has_shape(date, "0000-00-00") && (time.is_empty() || is_time_start(time))
}

/// Whether the text starts with the shape, where `0` stands for any digit.
fn has_shape(text: &str, shape: &str) -> bool {
    text.len() >= shape.len()
        && text.bytes().zip(shape.bytes()).all(|(byte, expected)| {
            if expected == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == expected
            }
        })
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

    use super::pnpm_workspace_packages;

    #[test]
    fn workspace_files_read_as_the_shared_table() -> serde_json::Result<()> {
        let table: Vec<BTreeMap<String, serde_json::Value>> = serde_json::from_str(include_str!(
            "../../../../fixtures/pnpm-workspace-packages-v1.json"
        ))?;
        assert!(!table.is_empty());
        for case in &table {
            let source = case["source"].as_str().unwrap_or_default();
            let expected = serde_json::from_value::<Option<Vec<String>>>(case["packages"].clone())?;
            assert_eq!(pnpm_workspace_packages(source), expected, "{source:?}");
        }
        Ok(())
    }
}
