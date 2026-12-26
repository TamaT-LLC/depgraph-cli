//! The `packages` list of pnpm-workspace.yaml. The Web worker applies the same
//! rules in `pnpm-workspace.ts`, and both are tested with
//! `fixtures/pnpm-workspace-packages-v1.json`.

use anyhow::{Context, Result};
use serde_json::Value;

use super::MAX_PLAN_PATH_CHARS;

/// Read the patterns of `packages`. Aliases, tags, and scalars on several lines
/// must not widen the workspace, so a file with them is an error.
pub(super) fn parse_pnpm_workspace_members(source: &str) -> Result<Vec<String>> {
    read_packages(source).context("pnpm packages must be a static list")
}

fn read_packages(source: &str) -> Option<Vec<String>> {
    let text = source.replace("\r\n", "\n");
    // A comment needs a space before it, except at the start of the file.
    let text = format!("\n{}", text.strip_prefix('\u{feff}').unwrap_or(&text));
    let mut content = skip_gap(&text);
    if let Some(rest) = content.strip_prefix("---")
        && rest.starts_with(char::is_whitespace)
    {
        content = skip_gap(rest);
    }
    if content.starts_with('{') {
        return read_json(content);
    }
    let start = &text[..text.len() - content.len()];
    if start.ends_with([' ', '\t']) {
        return None;
    }
    read_block_mapping(content)
}

fn read_json(content: &str) -> Option<Vec<String>> {
    let value = serde_json::from_str::<Value>(content).ok()?;
    let Some(packages) = value.get("packages") else {
        return Some(Vec::new());
    };
    packages
        .as_array()?
        .iter()
        .map(|pattern| pattern.as_str().map(str::to_owned))
        .collect()
}

fn read_block_mapping(content: &str) -> Option<Vec<String>> {
    let mut value = None;
    let mut offset = 0;
    for line in content.split_inclusive('\n') {
        if let Some(rest) = after_packages_key(line) {
            if value.is_some() {
                return None;
            }
            value = Some(offset + line.len() - rest.len());
        }
        offset += line.len();
    }
    let Some(start) = value else {
        // A key such as `? packages` or `!!str packages` is not read.
        let has_unread_key = content
            .lines()
            .any(|line| line.starts_with(['?', '!', '&']));
        return (!has_unread_key).then(Vec::new);
    };
    let value = &content[start..];
    let mut end = 0;
    for line in value.split_inclusive('\n') {
        if end > 0 && is_next_key(line) {
            break;
        }
        end += line.len();
    }
    read_value(&value[..end])
}

fn after_packages_key(line: &str) -> Option<&str> {
    let rest = ["packages", "\"packages\"", "'packages'"]
        .iter()
        .find_map(|key| line.strip_prefix(key))?;
    let rest = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then_some(rest)
}

/// Whether a line is no part of the value: a key or a document marker.
fn is_next_key(line: &str) -> bool {
    let is_item = line
        .strip_prefix('-')
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
    !is_item && !line.starts_with(|ch: char| ch.is_whitespace() || matches!(ch, '#' | ']'))
}

fn read_value(value: &str) -> Option<Vec<String>> {
    let mut list = skip_gap(value);
    if let Some(rest) = skip_anchor(list) {
        list = skip_gap(rest);
    }
    match list.strip_prefix('[') {
        Some(items) => read_flow_list(skip_gap(items)),
        None => read_block_list(list),
    }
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
        let trimmed = text.trim_start();
        if trimmed.len() == text.len() || !trimmed.starts_with('#') {
            return trimmed;
        }
        text = trimmed.find('\n').map_or("", |end| &trimmed[end..]);
    }
}

/// The text after an anchor and the space that ends it.
fn skip_anchor(text: &str) -> Option<&str> {
    let name = text.strip_prefix('&')?;
    let end = name.find(|ch: char| ch.is_whitespace() || is_flow_indicator(ch))?;
    (end > 0 && name[end..].starts_with(char::is_whitespace)).then(|| &name[end..])
}

fn is_flow_indicator(ch: char) -> bool {
    matches!(ch, ',' | '[' | ']' | '{' | '}')
}

fn read_scalar(text: &str, is_flow: bool) -> Option<(String, &str)> {
    let text = skip_anchor(text).map_or(text, |rest| rest.trim_start_matches([' ', '\t']));
    let end = match text.chars().next()? {
        '"' => double_quoted_end(text)?,
        '\'' => single_quoted_end(text)?,
        _ => plain_end(text, is_flow)?,
    };
    let (scalar, rest) = text.split_at(end);
    let value = match scalar.as_bytes()[0] {
        b'"' => serde_json::from_str::<String>(scalar).ok()?,
        b'\'' => scalar[1..end - 1].replace("''", "'"),
        _ => scalar.to_owned(),
    };
    let is_valid = !value.is_empty()
        && value.len() <= MAX_PLAN_PATH_CHARS
        && !value.chars().any(char::is_control);
    is_valid.then_some((value, rest))
}

fn double_quoted_end(text: &str) -> Option<usize> {
    let mut is_escaped = false;
    for (index, ch) in text.char_indices().skip(1) {
        match ch {
            '\n' => return None,
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = true,
            '"' => return Some(index + 1),
            _ => {}
        }
    }
    None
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

/// Where a plain scalar ends, without the spaces after it. `None` when it is an
/// alias, a tag, another construct, or a key.
fn plain_end(text: &str, is_flow: bool) -> Option<usize> {
    let mut end = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        let next = chars.peek().map(|(_, next)| *next);
        let is_before_space = next.is_none_or(char::is_whitespace);
        if index == 0
            && ("#&*!|>'\"%@`,[]{}".contains(ch) || ("-?:".contains(ch) && is_before_space))
        {
            return None;
        }
        if ch == '\n' || (is_flow && is_flow_indicator(ch)) || (ch == '#' && end < index) {
            break;
        }
        if ch == ':' && is_before_space {
            return None;
        }
        if !ch.is_whitespace() {
            end = index + ch.len_utf8();
        }
    }
    (end > 0).then_some(end)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::parse_pnpm_workspace_members;

    #[test]
    fn workspace_files_read_as_the_shared_table() -> serde_json::Result<()> {
        let table: Vec<BTreeMap<String, serde_json::Value>> = serde_json::from_str(include_str!(
            "../../../../fixtures/pnpm-workspace-packages-v1.json"
        ))?;
        assert!(!table.is_empty());
        for case in &table {
            let source = case["source"].as_str().unwrap_or_default();
            let expected = serde_json::from_value::<Option<Vec<String>>>(case["packages"].clone())?;
            assert_eq!(
                parse_pnpm_workspace_members(source).ok(),
                expected,
                "{source:?}"
            );
        }
        Ok(())
    }
}
